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

async def main():
    procs = []
    env = os.environ.copy()
    env["PYTHONPATH"] = BASE_DIR
    for name, path, port in SERVICES:
        p = subprocess.Popen([PYTHON_EXE, path], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(p)
    time.sleep(3)

    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            # Check Order service directly at high load to see true downstream capacity!
            print("--- Testing ORDER SERVICE DIRECTLY (Bypassing Gateway) ---")
            for rps in [100, 200, 300, 400, 450, 500]:
                records = []
                interval = 1.0 / rps
                t_start = time.time()
                t_end = t_start + 5.0
                tasks = []

                async def send_order(idx):
                    t0 = time.time()
                    try:
                        res = await client.post("http://127.0.0.1:8081/orders", json={"item": "SKU-TEST", "ts": t0}, timeout=3.5)
                        data = res.json() if res.status_code == 200 else {}
                        records.append((time.time() - t0, res.status_code, data.get("queue_wait_ms", 0.0), data.get("self_time_ms", 0.0)))
                    except Exception as e:
                        records.append((time.time() - t0, 0, 0.0, 0.0))

                count = 0
                while time.time() < t_end:
                    count += 1
                    t_target = t_start + count * interval
                    tasks.append(asyncio.create_task(send_order(count)))
                    delay = t_target - time.time()
                    if delay > 0:
                        await asyncio.sleep(delay)

                await asyncio.gather(*tasks)
                actual_dur = time.time() - t_start
                achieved_rps = len(records) / actual_dur

                succ = sum(1 for r in records if r[1] == 200)
                e503 = sum(1 for r in records if r[1] == 503)
                e504 = sum(1 for r in records if r[1] == 504)
                other_err = sum(1 for r in records if r[1] not in (200, 503, 504))
                lats = [r[0]*1000 for r in records if r[1] == 200]
                qwaits = [r[2] for r in records if r[1] == 200]
                p95 = np.percentile(lats, 95) if lats else 0
                q_p95 = np.percentile(qwaits, 95) if qwaits else 0
                print(f"Config {rps:3d} RPS | Achieved {achieved_rps:5.1f} RPS | 200={succ:4d}, 503={e503:3d}, 504={e504:3d}, err={other_err:2d} | P95={p95:6.1f}ms | Q_wait_P95={q_p95:6.1f}ms")
                await asyncio.sleep(1.0)
    finally:
        for p in procs:
            p.terminate()
            p.wait(timeout=2)

if __name__ == "__main__":
    asyncio.run(main())
