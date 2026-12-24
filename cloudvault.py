import boto3
import os
import re
import hashlib
import logging

from botocore.exceptions import ClientError
from botocore.config import Config


# =====================================
# AWS S3 CONFIGURATION
# =====================================

BUCKET_NAME = (
    os.environ.get("BUCKET_NAME")
    or "cloudvault-2027-venugeethan"
)

REGION = (
    os.environ.get("AWS_DEFAULT_REGION")
    or os.environ.get("AWS_REGION")
    or "ap-south-1"
)

s3 = boto3.client(
    "s3",
    region_name=REGION,
    config=Config(
        signature_version="s3v4",
        retries={
            "max_attempts": 3,
            "mode": "standard"
        }
    )
)


# =====================================
# LOGGING CONFIGURATION
# =====================================

logger = logging.getLogger(__name__)


# =====================================
# FILE VALIDATION
# =====================================

ALLOWED_EXTENSIONS = {
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".txt",
    ".docx",
    ".xlsx",
    ".csv"
}


def validate_file_name(file_name):

    if not file_name or not file_name.strip():
        return None

    safe_name = os.path.basename(file_name.strip())

    # Reject path traversal and unsafe names
    if safe_name != file_name.strip():
        return None

    if safe_name in {".", ".."}:
        return None

    extension = os.path.splitext(safe_name)[1].lower()

    if extension not in ALLOWED_EXTENSIONS:
        return None

    return safe_name


# =====================================
# SHA-256 CHECKSUM
# =====================================

def calculate_sha256(file_path):

    sha256_hash = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):
            sha256_hash.update(chunk)

    return sha256_hash.hexdigest()


# =====================================
# UPLOAD FILE
# =====================================

def upload_file(file_path):

    try:

        if not os.path.isfile(file_path):

            print("Error: File does not exist!")
            return

        file_name = validate_file_name(
            os.path.basename(file_path)
        )

        if not file_name:

            print("Invalid file name or file type!")
            return

        file_sha256 = calculate_sha256(file_path)

        s3.upload_file(
            file_path,
            BUCKET_NAME,
            file_name,
            ExtraArgs={
                "ServerSideEncryption": "AES256",
                "Metadata": {
                    "sha256": file_sha256
                }
            }
        )

        print("\nFile uploaded successfully!")
        print("File:", file_name)
        print("SHA-256:", file_sha256)

        logging.info(
            "Uploaded file: %s",
            file_name
        )

    except (ClientError, OSError) as error:

        logging.exception("Upload failed")

        print("Upload failed:", error)


# =====================================
# DOWNLOAD FILE
# =====================================

def download_file(file_name):

    try:

        safe_name = validate_file_name(file_name)

        if not safe_name:

            print("Please enter a valid file name!")
            return

        # Check whether the object exists
        response = s3.get_object(
            Bucket=BUCKET_NAME,
            Key=safe_name
        )

        expected_sha256 = response.get(
            "Metadata", {}
        ).get("sha256")

        download_path = "downloaded_" + safe_name

        sha256_hash = hashlib.sha256()

        try:

            with open(download_path, "wb") as output_file:

                body = response["Body"]

                for chunk in iter(
                    lambda: body.read(1024 * 1024),
                    b""
                ):

                    output_file.write(chunk)
                    sha256_hash.update(chunk)

                body.close()

            actual_sha256 = sha256_hash.hexdigest()

            print("\nDownload completed!")
            print("File:", download_path)

            if expected_sha256:

                if actual_sha256 == expected_sha256:

                    print("Integrity check: PASSED")
                    print("SHA-256 checksum matches.")

                    logging.info(
                        "Download and checksum verified: %s",
                        safe_name
                    )

                else:

                    print("WARNING: CHECKSUM MISMATCH!")
                    print("Downloaded file may have changed.")

                    logging.error(
                        "Checksum mismatch for %s",
                        safe_name
                    )

            else:

                print(
                    "Checksum unavailable: "
                    "This file has no SHA-256 metadata."
                )

                logging.warning(
                    "No SHA-256 metadata for %s",
                    safe_name
                )

        except OSError:

            if os.path.exists(download_path):
                os.remove(download_path)

            raise

    except ClientError as error:

        error_code = error.response.get(
            "Error", {}
        ).get("Code", "")

        if error_code in {"NoSuchKey", "404", "NotFound"}:

            print("File not found in CloudVault!")

        else:

            print("Download failed:", error)

        logging.exception("Download failed")

    except OSError as error:

        print("Local file operation failed:", error)
        logging.exception("Local download operation failed")


# =====================================
# LIST ALL FILES
# =====================================

def list_files():

    try:

        paginator = s3.get_paginator(
            "list_objects_v2"
        )

        print("\n===== CLOUDVAULT STORED FILES =====")

        found = False

        for page in paginator.paginate(
            Bucket=BUCKET_NAME
        ):

            for obj in page.get("Contents", []):

                found = True

                print(
                    f"{obj['Key']} - "
                    f"{obj['Size']} bytes"
                )

        if not found:

            print("No files found.")

    except ClientError as error:

        print("Listing failed:", error)
        logging.exception("Listing failed")


# =====================================
# DELETE FILE
# =====================================

def delete_file(file_name):

    try:

        safe_name = validate_file_name(file_name)

        if not safe_name:

            print("Invalid file name!")
            return

        # Verify that the object exists
        s3.head_object(
            Bucket=BUCKET_NAME,
            Key=safe_name
        )

        s3.delete_object(
            Bucket=BUCKET_NAME,
            Key=safe_name
        )

        print("\nFile deleted successfully!")

        logging.info(
            "Deleted file: %s",
            safe_name
        )

    except ClientError as error:

        error_code = error.response.get(
            "Error", {}
        ).get("Code", "")

        if error_code in {"404", "NoSuchKey", "NotFound"}:

            print("File not found!")

        else:

            print("Delete failed:", error)

        logging.exception("Delete operation failed")


# =====================================
# MAIN MENU
# =====================================

if __name__ == "__main__":

    logging.basicConfig(
        filename="cloudvault.log",
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s"
    )

    while True:

        print("\n========== CLOUDVAULT ==========")
        print("1. Upload file")
        print("2. Download file")
        print("3. List files")
        print("4. Delete file")
        print("5. Exit")

        choice = input("\nEnter your choice: ").strip()

        if choice == "1":

            path = input("Enter file path: ").strip()
            upload_file(path)

        elif choice == "2":

            name = input("Enter file name: ").strip()
            download_file(name)

        elif choice == "3":

            list_files()

        elif choice == "4":

            name = input("Enter file name: ").strip()

            confirm = input(
                "Are you sure you want to delete? (yes/no): "
            ).strip().lower()

            if confirm == "yes":

                delete_file(name)

            else:

                print("Deletion cancelled.")

        elif choice == "5":

            print("Thank you for using CloudVault!")
            break

        else:

            print("Invalid choice. Please try again.")