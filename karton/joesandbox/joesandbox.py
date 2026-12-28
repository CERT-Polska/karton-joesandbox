import asyncio
import contextlib
import glob
import logging
import os
import tempfile
import zipfile
from collections.abc import AsyncIterator
from typing import IO, Any, cast

import aioboto3
import aiohttp
from aiobotocore.session import ClientCreatorContext
from aiohttp import ClientResponse, FormData
from karton.core.asyncio import Karton, RemoteResource, Resource, Task

from .__version__ import __version__

logger = logging.getLogger("karton.joesandbox")


def get_base_from_joesandbox_dump(dump_name: str) -> str | None:
    """
    JoeSandbox dumps come in three formats:
    1) raw dumps with .sdmp extension, e.g.
        00000002.00000003.385533966.003C0000.00000004.00000001.sdmp
    2) dumps that start with 0x4d5a bytes
        2.1) unmodified with .raw.unpack extension, e.g.
            0.0.tmpi0shwswy.exe.1290000.0.raw.unpack
        2.2) modified by joesandbox engine with .unpack extension, e.g.
            0.0.tmpi0shwswy.exe.1290000.0.unpack
    Returns None if base address can't be determined
    """
    if "sdmp" in dump_name:
        return hex(int(dump_name.split(".")[3], 16))
    elif "raw.unpack" in dump_name:
        return hex(int(dump_name.split(".")[-4], 16))
    elif "unpack" in dump_name:
        return hex(int(dump_name.split(".")[-3], 16))
    else:
        return None


class JoeSandbox:
    """
    AsyncIO JoeSandbox client
    """

    MAX_RETRIES = 5
    RETRY_DELAY = 5

    def __init__(self, api_url: str, api_key: str, user_agent: str) -> None:
        self.api_url = api_url
        self.api_key = api_key
        self.user_agent = user_agent

    @contextlib.asynccontextmanager
    async def make_request(
        self,
        path: str,
        params: dict[str, str],
        files: dict[str, tuple[str, IO[bytes]]] | None = None,
        retry_on_failure: bool = False,
    ) -> AsyncIterator[ClientResponse]:
        """
        Makes a request to the JoeSandbox API.

        All API calls are implemented as POST requests.
        """
        params = {
            **params,
            "apikey": self.api_key,
        }
        headers = {
            "User-Agent": self.user_agent,
        }
        data = FormData()
        for field, value in params.items():
            if field.endswith("[]"):
                for element in value.split(","):
                    data.add_field(field, element)
            else:
                data.add_field(field, value)
        if files is not None:
            for field, (file_name, file_stream) in files.items():
                data.add_field(
                    field,
                    file_stream,
                    filename=file_name,
                    content_type="application/octet-stream",
                )
        async with aiohttp.ClientSession() as session:
            retries = self.MAX_RETRIES
            while True:
                try:
                    async with session.post(
                        f"{self.api_url}{path}",
                        data=data,
                        headers=headers,
                    ) as response:
                        if response.status != 200:
                            logger.info(
                                "Got error %s: %s",
                                response.status,
                                await response.content.read(),
                            )
                            response.raise_for_status()
                        yield response
                        return
                except aiohttp.ClientError as e:
                    if isinstance(e, aiohttp.ClientResponseError) and e.status < 500:
                        # Always raise non-5xx
                        raise
                    retries -= 1
                    if not retries or not retry_on_failure:
                        raise
                    logger.warning(
                        "Request failed: %s. Retrying %s in %d seconds",
                        e,
                        path,
                        self.RETRY_DELAY,
                    )
                await asyncio.sleep(self.RETRY_DELAY)

    async def submit(
        self,
        sample_name: str,
        sample_file: IO[bytes],
        submission_params: dict[str, str],
    ) -> str:
        async with self.make_request(
            "v2/submission/new",
            params={**submission_params, "accept-tac": "1"},
            files={"sample": (sample_name, sample_file)},
        ) as response:
            response_json = await response.json()
            return response_json["data"]["submission_id"]

    async def get_submission_info(
        self,
        submission_id: str,
    ) -> dict[str, Any]:
        async with self.make_request(
            "v2/submission/info",
            params={"submission_id": submission_id},
            retry_on_failure=True,
        ) as response:
            response_json = await response.json()
            return response_json["data"]

    async def download_analysis_file(
        self,
        webid: str,
        run: int,
        resource_type: str,
        output_path: str,
    ) -> bool:
        try:
            async with self.make_request(
                "v2/analysis/download",
                params={
                    "webid": webid,
                    "run": str(run),
                    "type": resource_type,
                },
            ) as response:
                with open(output_path, "wb") as file:
                    async for chunk in response.content.iter_chunked(32768):
                        file.write(chunk)
            return True
        except aiohttp.ClientResponseError as e:
            if e.status in (404, 400):
                return False
            else:
                raise


class JoeSandboxKarton(Karton):
    """
    Integrates JoeSandbox with MWDB
    """

    identity = "karton.joesandbox"
    version = __version__
    filters = [{"type": "joesandbox"}, {"type": "joesandbox-submission"}]
    egress_filters = [
        {"type": "joesandbox-submission"},
        {"type": "sample", "stage": "analyzed"},
        {"type": "analysis"},
    ]

    resources_to_download = ["html", "pcap"]
    concurrency_limit = 4

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.jbxapi = JoeSandbox(
            api_url=self.config["joesandbox"]["apiurl"],
            api_key=self.config["joesandbox"]["apikey"],
            user_agent=JoeSandboxKarton.identity,
        )
        self.joe_s3_bucket = self.config["joesandbox"]["s3_bucket"]
        self.joe_s3_session = aioboto3.Session()

        self.submission_params = {}
        for k in self.config["submission.params"]:
            self.submission_params[k] = self.config.get("submission.params", k)

        self.log.info(f"resources_to_download: {self.resources_to_download}")
        self.log.info(f"submission_params: {self.submission_params}")

    @property
    def joe_s3(self) -> ClientCreatorContext:
        return self.joe_s3_session.client(
            "s3",
            endpoint_url=self.config.get("joesandbox", "s3_address"),
            aws_access_key_id=self.config.get("joesandbox", "s3_access_key"),
            aws_secret_access_key=self.config.get("joesandbox", "s3_secret_key"),
        )

    async def process(self, task: Task) -> None:
        """
        Schedule JoeSandbox analysis for the task.

        Samples are submitted to the JoeSandbox API and then submission task
        is generated for analysis tracking. When completed, reports are stored
        in S3 and memdumps/unpacked/dropped files are pushed to karton for
        further processing.
        """
        if task.headers["type"] == "joesandbox":
            # Get the incoming sample
            sample = cast(RemoteResource, task.get_resource("sample"))
            # Download the resource to a temporary file and schedule analysis.
            async with sample.download_temporary_file() as sample_file:
                submission_id = await self.jbxapi.submit(
                    sample_name=sample.name,
                    sample_file=sample_file,
                    submission_params=self.submission_params,
                )
            self.log.info(
                f"Successfully submitted sample for analysis. "
                f"Submission id: {submission_id}"
            )
            task = Task(
                headers={
                    "type": "joesandbox-submission",
                },
                payload={
                    "sample": sample,
                    "submission_id": submission_id,
                },
            )
            await self.send_task(task)
            return
        elif task.headers["type"] == "joesandbox-submission":
            sample = cast(RemoteResource, task.get_resource("sample"))
            submission_id = task.payload["submission_id"]
            self.log.info(f"Got submission id: {submission_id} for tracking.")
            submission_status = None

            # Wait for submission to finished.
            for try_no in range(60):
                submission_info = await self.jbxapi.get_submission_info(submission_id)
                submission_status = submission_info["status"]
                self.log.info(
                    f"Checking {submission_id} submission status: {submission_status}"
                )
                if submission_status == "finished":
                    break
                await asyncio.sleep(60)
            else:
                raise RuntimeError(
                    f"Timeout: submission status is still '{submission_status}'"
                )

            # Get webid of most relevant analysis
            most_relevant_webid = submission_info["most_relevant_analysis"]["webid"]
            for analysis in submission_info["analyses"]:
                if analysis["webid"] == most_relevant_webid:
                    most_relevant_analysis = analysis
                    break
            else:
                raise RuntimeError(
                    f"Most relevant analysis not found ({most_relevant_webid})"
                )

            # Get preferred run with highest score
            best_run: tuple[dict, int] | None = None
            for run_no, run_info in enumerate(most_relevant_analysis["runs"]):
                if run_info["detection"] == "unknown":
                    continue
                if best_run is None or run_info["score"] > best_run[0]["score"]:
                    best_run = (run_info, run_no)

            if best_run is None:
                raise RuntimeError("No preferred run found")

            preferred_run, preferred_run_no = best_run

            self.log.info(
                "Preferred run: %s (score %d)",
                preferred_run["system"],
                preferred_run["score"],
            )

            await asyncio.gather(
                self.process_dumps(
                    sample=sample,
                    webid=most_relevant_webid,
                    run_no=preferred_run_no,
                    root_uid=task.root_uid,
                ),
                *(
                    self.pull_analysis_resource(
                        webid=most_relevant_webid,
                        run_no=preferred_run_no,
                        resource_type=resource_type,
                        root_uid=task.root_uid,
                    )
                    for resource_type in self.resources_to_download
                ),
            )

            detection_info = await self.pull_detection_info(webid=most_relevant_webid)
            results = {
                "karton_id": task.root_uid,
                "submission_id": submission_id,
                "webid": most_relevant_webid,
                "run": preferred_run_no,
                **detection_info,
            }
            self.log.info("Analysis done, reporting results")
            task = Task(
                headers={
                    "type": "sample",
                    "stage": "analyzed",
                },
                payload={
                    "sample": sample,
                    "attributes": {
                        "joesandbox-results": [results],
                    },
                },
            )
            await self.send_task(task)
            return

    async def pull_detection_info(
        self,
        webid: str,
    ) -> dict:
        self.log.info("Pulling detection info (webid = %s)", webid)
        async with self.jbxapi.make_request(
            "v2/analysis/info",
            params={
                "webid": webid,
            },
            retry_on_failure=True,
        ) as response:
            json_response = await response.json()
            data = json_response["data"]
            return {
                "threatname": data["threatname"],
                "score": data["score"],
                "detection": data["detection"],
            }

    async def pull_analysis_resource(
        self, webid: str, run_no: int, resource_type: str, root_uid: str
    ) -> bool:
        s3_name_prefix = "/".join([*root_uid[0:4], root_uid])
        try:
            self.log.info(
                "Pulling %s (webid = %s, run_no = %d)", resource_type, webid, run_no
            )
            async with self.jbxapi.make_request(
                "v2/analysis/download",
                params={
                    "webid": webid,
                    "run": str(run_no),
                    "type": resource_type,
                },
                retry_on_failure=True,
            ) as response:
                with tempfile.TemporaryFile() as tmpfile:
                    async for chunk in response.content.iter_chunked(32768):
                        tmpfile.write(chunk)
                    tmpfile.seek(0)
                    object_name = f"{s3_name_prefix}/report.{resource_type}"
                    self.log.info(
                        "Pushing %s to S3:%s (webid = %s, run_no = %d)",
                        resource_type,
                        object_name,
                        webid,
                        run_no,
                    )
                    async with self.joe_s3 as s3:
                        await s3.upload_fileobj(
                            Bucket=self.joe_s3_bucket,
                            Key=object_name,
                            Fileobj=tmpfile,
                        )
            return True
        except aiohttp.ClientResponseError as e:
            if e.status in (404, 400):
                self.log.info(
                    "%s not found (status = %d, webid = %s, run_no = %d)",
                    resource_type,
                    e.status,
                    webid,
                    run_no,
                )
                return False
            raise

    async def process_dumps(
        self, sample: RemoteResource, webid: str, run_no: int, root_uid: str
    ) -> None:
        # Joe Sandbox keeps useful artifacts both in memdumps and unpackpe
        dump_types = ["memdumps", "unpackpe"]
        with tempfile.TemporaryDirectory() as output_dir:
            for dump_type in dump_types:
                self.log.info(
                    "Pulling %s (webid = %s, run_no = %d)", dump_type, webid, run_no
                )
                output_path = os.path.join(output_dir, f"{dump_type}.zip")
                success = await self.jbxapi.download_analysis_file(
                    webid=webid,
                    run=run_no,
                    resource_type=dump_type,
                    output_path=output_path,
                )
                if not success:
                    self.log.warning("Resource %s not found", dump_type)
                    continue

                s3_name_prefix = "/".join([*root_uid[0:4], root_uid])
                object_name = f"{s3_name_prefix}/report.{dump_type}"
                self.log.info(
                    "Pushing %s to S3:%s (webid = %s, run_no = %d)",
                    dump_type,
                    object_name,
                    webid,
                    run_no,
                )
                async with self.joe_s3 as client:
                    with open(output_path, "rb") as f:
                        await client.put_object(
                            Bucket=self.joe_s3_bucket,
                            Key=f"{s3_name_prefix}/report.{dump_type}",
                            Body=f,
                        )

                # Dumps from JoeSandbox are protected with password 'infected'
                dumps_dir = f"{output_dir}/dumps"
                with zipfile.ZipFile(output_path, "r") as zip_ref:
                    zip_ref.extractall(dumps_dir, pwd=b"infected")

                zip_dumps_path = f"{output_dir}/report.{dump_type}.zip"
                with zipfile.ZipFile(zip_dumps_path, "w") as zip_ref:
                    dumps_metadata = []
                    for fname in glob.glob(f"{dumps_dir}/*"):
                        base_fname = os.path.basename(fname)
                        base_address = get_base_from_joesandbox_dump(base_fname)
                        if base_address is None:
                            self.log.warning(
                                "Ignoring dump without base information: %s", base_fname
                            )
                            continue

                        dumps_metadata.append(
                            {"filename": base_fname, "base_address": base_address}
                        )
                        zip_ref.write(fname, base_fname)

                self.log.info(
                    "Pushing task with dumps from %s (webid = %s, run_no = %d)",
                    dump_type,
                    webid,
                    run_no,
                )
                task = Task(
                    headers={"type": "analysis"},
                    payload={
                        "sample": sample,
                        "dumps.zip": Resource(name="dumps.zip", path=zip_dumps_path),
                        "dumps_metadata": dumps_metadata,
                    },
                )
                await self.send_task(task)
