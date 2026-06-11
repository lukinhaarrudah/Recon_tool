# AutoRecon 🔍

AutoRecon is a lightweight, multithreaded Python script created to automate the initial reconnaissance and subdomain enumeration phase for Bug Bounty hunting. 

It queries public APIs (like crt.sh and HackerTarget) to discover subdomains, and then uses a ThreadPoolExecutor to quickly validate via HTTP/HTTPS probing which subdomains are alive.

## Features
- **Fast and Concurrent:** Uses Python's `concurrent.futures` to validate hundreds of subdomains concurrently.
- **Cross-Platform:** Written in pure Python 3. Works out-of-the-box on Linux, Windows, or Mac.
- **API integrations:** Pulls data from `crt.sh` and `HackerTarget`.
- **Easy Output:** Saves all live subdomains straight into an output file for pipelining with other tools (like Nuclei or Nmap).

## Installation

Ensure you have Python 3 installed. Clone this repository and install the required dependencies:

```bash
git clone https://github.com/lukinhaarrudah/AutoRecon.git
cd AutoRecon
pip install -r requirements.txt
```

## Usage

```bash
python autorecon.py -d example.com -t 20 -o live_subdomains.txt
```

### Arguments
- `-d`, `--domain` : Target domain (Required)
- `-t`, `--threads`: Number of threads to use for HTTP probing (Default: 15)
- `-o`, `--output` : Filename to save the output of discovered live subdomains.

## Author
Created for educational purposes and personal workflow improvement during Bug Bounty assessments.
