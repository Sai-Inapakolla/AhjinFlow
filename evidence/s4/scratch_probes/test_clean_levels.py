import sys
import os
import time
import subprocess
import asyncio
import numpy as np
import httpx

PYTHON_EXE = sys.executable
BASE_DIR = r"d:\My projects\AhjinFlow"

SERVICES = [
    ("inventory-service", os.path.join(BASE_DIR, "services", "inventory", "main.py"), 8083),
    ("payment-service", os.path.join(BASE_DIR, "services", "payment", "main.py"), 8082),
    ("order-service", os.path.join(BASE_DIR, "services", "order", "main.py"), 8081),
    ("gateway", os.path.join(BASE_DIR, "services", "gateway", "main.py"), 8080),
    ("docker-proxy", os.path.join(BASE_DIR, "platform_core", "proxy", "main.py"), 9000),
]

def run_stack():
    env = os.environ.copy()
    env["PYTHONPATH"] = BASE_DIR
    procs = []
    for name, path, port in SERVICES:
        p = subprocess.Popen([PYTHON_EXE, path], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(p)
    time.sleep(2.5)
    return procs

def stop_stack(procs):
    for p in procs:
        p.terminate()
        try:
            p.wait(timeout=2)
        except Exception:
            p.kill()
    time.sleep(1.0)

async def test_level(rps):
    procs = run_stack()
    try:
        async with httpx.AsyncClient(timeout=3.5) as client:
            await client.post("http://127.0.0.1:8080/admin/limiter?enabled=false")
            w_tasks = []
            for _ in range(50):
                w_tasks.append(client.post("http://127.0.0.1:8080/order", json={"item": "W", "ts": time.time()}, headers={"X-Client-ID": "standard_user"}))
            await asyncio.gather(*w_tasks, return_exceptions=True)

            interval = 1.0 / rps
            nom_ratio = 20.0 / rps
            for tick in range(1, 4):
                tick_records = []
                t_start = time.time()
                t_end = t_start + 10.0
                tasks = []
                async def send(c_id):
                    t0 = time.time()
                    try:
                        res = await client.post("http://127.0.0.1:8080/order", json={"item": "R", "ts": t0}, headers={"X-Client-ID": c_id}, timeout=3.0)
                        d = res.json() if res.status_code == 200 else {}
                        tick_records.append((time.time() - t0, res.status_code, c_id, d.get("queue_wait_ms", 0.0)))
                    except Exception:
                        tick_records.append((time.time() - t0, 0, c_id, 0.0))

                t_next = time.time()
                while time.time() < t_end:
                    c_id = "standard_user" if np.random.rand() < nom_ratio else "bulk_worker"
                    tasks.append(asyncio.create_task(send(c_id)))
                    t_next += interval
                    delay = t_next - time.time()
                    if delay > 0:
                        await asyncio.sleep(delay)
                    elif delay < -0.05:
                        t_next = time.time()
                await asyncio.gather(*tasks)
                dur = time.time() - t_start
                achieved = len(tick_records) / dur

                nom = [r for r in tick_records if r[2] == "standard_user"]
                nom_200 = sum(1 for r in nom if r[1] == 200)
                nom_429 = sum(1 for r in nom if r[1] == 429)
                bulk = [r for r in tick_records if r[2] == "bulk_worker"]
                bulk_429 = sum(1 for r in bulk if r[1] == 429)

                nom_lats = [min(3000.0, r[0]*1000) if r[1] == 200 else 3000.0 for r in nom]
                p95 = np.percentile(nom_lats, 95) if nom_lats else 0
                q_p95 = np.percentile([r[3] for r in nom if r[1] == 200], 95) if any(r[1] == 200 for r in nom) else 0
                G = min(1.0, nom_200 / max(min(len(nom), 250), 1))
                is_breach = (p95 > 346.68) or (G < 0.90)
                print(f"RPS {rps:3d} (excess={rps-25:3d}) | Tick {tick} | Achieved {achieved:5.1f} RPS | Nom {nom_200:3d}/{len(nom):3d} (429={nom_429:2d}) | Bulk 429={bulk_429:3d} | Nom P95={p95:6.1f}ms | Q_wait={q_p95:5.1f}ms | Breach={is_breach}")
    finally:
        stop_stack(procs)

async def main():
    for r in [75, 80, 85, 90]:
        await test_level(r)
        await asyncio.sleep(1.0)

if __name__ == "__main__":
    asyncio.run(main())
