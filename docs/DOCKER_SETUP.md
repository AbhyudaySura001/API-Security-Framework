# Docker Setup Guide — Vulnerable API Lab Environments

This guide walks you through installing Docker and running crAPI and vAPI
on your local machine for safe penetration testing practice.

---

## Step 1: Install Docker Desktop

### Windows

1. Download Docker Desktop from https://www.docker.com/products/docker-desktop/
2. Run the installer — accept defaults.
3. When prompted, enable **WSL 2** backend (recommended over Hyper-V).
4. Restart your computer when asked.
5. Open Docker Desktop — wait for the engine to start (whale icon in system tray turns steady).
6. Open a terminal and verify:
   ```
   docker --version
   docker compose version
   ```

### Linux (Ubuntu/Debian)

```bash
# Install Docker Engine
sudo apt update
sudo apt install -y docker.io docker-compose-plugin
sudo systemctl enable --now docker

# Add your user to the docker group (avoids needing sudo)
sudo usermod -aG docker $USER
# Log out and back in for group change to take effect

# Verify
docker --version
docker compose version
```

### Kali Linux

Docker is already in the Kali repos:

```bash
sudo apt update
sudo apt install -y docker.io docker-compose-plugin
sudo systemctl enable --now docker
sudo usermod -aG docker $USER
```

---

## Step 2: Run crAPI (Completely Ridiculous API)

crAPI is OWASP's purpose-built vulnerable vehicle management API covering
all 10 OWASP API Security Top 10 categories.

```bash
# Clone the repo
git clone https://github.com/OWASP/crAPI.git
cd crAPI

# Start all services (this pulls ~2GB of images on first run)
docker compose up -d

# Wait 60-90 seconds for all services to initialize
# Check status:
docker compose ps
```

**URLs after startup:**
- Web UI: http://localhost:8888
- API:    http://localhost:8888 (same host)
- Mailhog (email catcher): http://localhost:8025

**Test that it's working:**
```bash
curl http://localhost:8888/identity/api/auth/signup
# Should return a 405 or similar (not connection refused)
```

**Run the scan:**
```bash
cd /path/to/API-Security-Framework
python run_crapi_scan.py
```

**Stop crAPI when done:**
```bash
cd /path/to/crAPI
docker compose down
```

---

## Step 3: Run vAPI (OWASP API Top 10 Exercise)

vAPI maps each endpoint group to exactly one OWASP API Top 10 category,
so it's ideal for validating your scanner's detection coverage.

```bash
# Clone the repo
git clone https://github.com/roottusk/vapi.git
cd vapi

# Start the service
docker compose up -d

# Check status:
docker compose ps
```

**URL after startup:**
- API: http://localhost  (port 80) or http://localhost:5000 depending on version

**Test that it's working:**
```bash
curl http://localhost/vapi
# Should return some response (not connection refused)
```

**Run the scan:**
```bash
cd /path/to/API-Security-Framework
python run_vapi_scan.py
# Or test specific API categories:
python run_vapi_scan.py --api-range 1-5
```

**Stop vAPI when done:**
```bash
cd vapi
docker compose down
```

---

## Troubleshooting

**"Cannot connect to the Docker daemon"**
- Windows: Make sure Docker Desktop is running (whale icon in system tray).
- Linux: Run `sudo systemctl start docker`.

**"Port already in use"**
- Check what's using the port: `netstat -tlnp | grep 8888`
- Stop the conflicting service or change the port in docker-compose.yml.

**crAPI services not fully started**
- Some crAPI services (especially the workshop) take 60-90 seconds to initialize.
- Check logs: `docker compose logs -f workshop`
- If a service keeps restarting, try: `docker compose down && docker compose up -d`

**"Permission denied" on Linux**
- Either use `sudo docker ...` or add yourself to the docker group:
  `sudo usermod -aG docker $USER` then log out and back in.

**Low disk space**
- Docker images can be large. Free space with: `docker system prune -a`

---

## Hardware Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| RAM       | 4 GB    | 8 GB+       |
| Disk      | 10 GB   | 20 GB       |
| CPU       | 2 cores | 4 cores     |

Both crAPI and vAPI can run on the same machine, but not simultaneously
unless you have 8GB+ RAM. Run one at a time for best results.
