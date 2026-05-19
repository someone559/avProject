import requests
import os
import time

# --- CONFIG ---
API_KEY = ""  # <-- Replace this
HEADERS = {
    "accept": "application/json",
    "x-apikey": API_KEY
}

# --- FUNCTIONS ---

def list_of_paths(origin_path):
    """Recursively collect all file paths in a folder."""
    paths = []
    for entry in os.listdir(origin_path):
        full_path = os.path.join(origin_path, entry)
        if os.path.isdir(full_path):
            paths.extend(list_of_paths(full_path))
        else:
            paths.append(full_path)
    return paths

def upload_files(files_list):
    """Upload files to VirusTotal and return jobs dictionary."""
    url = "https://www.virustotal.com/api/v3/files"
    jobs_list = {}
    failed_files = []
    
    for file_path in files_list:
        try:
            with open(file_path, "rb") as f:
                files = {"file": (os.path.basename(file_path), f, "application/octet-stream")}
                response = requests.post(url, files=files, headers=HEADERS, timeout=30)
        except Exception as e:
            print(f"Failed to upload {file_path}: {e}")
            failed_files.append(file_path)
            continue

        if response.status_code == 429:
            print("Rate limit hit. Waiting 60 seconds...")
            time.sleep(60)
            # Retry this file on next round
            failed_files.append(file_path)
        elif response.status_code == 200:
            try:
                data = response.json()
                job_id = data.get("data", {}).get("id")
                if job_id:
                    jobs_list[file_path] = {"status": "pending", "result": None, "id": job_id}
                    time.sleep(15)  # VT free API: 4 requests per minute -> ~15s delay
                else:
                    print(f"No job ID returned for {file_path}")
                    failed_files.append(file_path)
            except Exception as e:
                print(f"Error parsing response for {file_path}: {e}")
                failed_files.append(file_path)
        else:
            print(f"Upload failed for {file_path}: {response.status_code} {response.text}")
            failed_files.append(file_path)

    return jobs_list, failed_files

def get_results(jobs):
    """Update jobs dict with latest scan results from VirusTotal."""
    for path, job in jobs.items():
        if job["status"] == "completed":
            continue
        try:
            url = f"https://www.virustotal.com/api/v3/analyses/{job['id']}"
            response = requests.get(url, headers=HEADERS)
            if response.status_code != 200:
                continue  # Skip if API error
            data = response.json()
            status = data.get("data", {}).get("attributes", {}).get("status")
            job["status"] = status
            if status == "completed":
                job["result"] = data["data"]["attributes"]["stats"]
        except Exception as e:
            print(f"Error fetching result for {path}: {e}")

def is_safe(job_info):
    """Return string describing file status."""
    if job_info["result"] is None:
        return "processing"
    stats = job_info["result"]
    if stats.get("malicious", 0) > 0:
        return "malicious"
    if stats.get("suspicious", 0) > 0:
        return "suspicious"
    return "safe"

# --- MAIN ---
def main():
    origin_path = input("Enter the file/folder to scan: ").strip('"')
    files_to_scan = list_of_paths(origin_path)
    if not files_to_scan:
        print("No files found to scan.")
        return

    print(f"Found {len(files_to_scan)} files. Uploading to VirusTotal...")
    jobs_list, failed_files = upload_files(files_to_scan)

    # Poll results until all completed or max retries reached
    max_checks = 50
    check_count = 0
    while any(job["status"] != "completed" for job in jobs_list.values()) and check_count < max_checks:
        get_results(jobs_list)

        # Print progress
        print("\nCurrent status:")
        for i, path in enumerate(files_to_scan, 1):
            if path in failed_files:
                status = "upload failed"
            else:
                status = is_safe(jobs_list.get(path, {"result": None}))
            print(f"{i}. {path}: {status}")

        time.sleep(15)  # Wait before next polling
        check_count += 1

    print("\nFinal results:")
    for i, path in enumerate(files_to_scan, 1):
        if path in failed_files:
            status = "upload failed"
        else:
            status = is_safe(jobs_list.get(path, {"result": None}))
        print(f"{i}. {path}: {status}")
    print("Failed to scan:")
    for i, path in enumerate(failed_files,1):
        if len(failed_files)>0:
            print(str(i)+". "+path )
        else:
            print("none")

if __name__ == "__main__":
    main()