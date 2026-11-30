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
        async with httpx.AsyncClient(timeout=3.0) as client:
            await client.post("http://127.0.0.1:8080/admin/limiter?enabled=false")
            
            for rps in [210, 230, 250, 270]:
                records = []
                interval = 1.0 / rps
                t_end = time.time() + 10.0
                tasks = []
                async def send(c_id):
                    t0 = time.time()
                    try:
                        res = await client.post("http://127.0.0.1:8080/order", json={"item": "SKU-DIAG", "ts": t0}, headers={"X-Client-ID": c_id}, timeout=3.0)
                        records.append((time.time() - t0, res.status_code, c_id))
                    except Exception as e:
                        records.append((time.time() - t0, 0, c_id))

                while time.time() < t_end:
                    tasks.append(asyncio.create_task(send("standard_user" if np.random.rand() < 0.2 else "bulk_worker")))
                    await asyncio.sleep(interval)
                await asyncio.gather(*tasks)

                nom_recs = [r for r in records if r[2] == "standard_user"]
                nom_lats = [min(3000.0, r[0]*1000) if r[1] == 200 else 3000.0 for r in nom_recs]
                p95 = np.percentile(nom_lats, 95) if nom_lats else 0
                p50 = np.percentile(nom_lats, 50) if nom_lats else 0
                nom_200 = sum(1 for r in nom_recs if r[1] == 200)
                nom_429 = sum(1 for r in nom_recs if r[1] == 429)
                nom_err = sum(1 for r in nom_recs if r[1] not in (200, 429))
                n_adm = len(nom_recs) - nom_429
                r = (nom_err / max(n_adm, 1)) if n_adm > 0 else 0
                G = min(1.0, nom_200 / max(min(len(nom_recs), 250), 1))
                is_breach = (r >= 0.05) or (p95 > 346.68) or (G < 0.90)
                print(f"Offered {rps:3d} RPS (excess={rps-25:3d}): Nom {nom_200}/{len(nom_recs)} (200 OK), {nom_429} (429) | P50={p50:.1f}ms | P95={p95:.1f}ms | G={G:.3f} | Breach={is_breach}")
                await asyncio.sleep(1.0)
    finally:
        for p in procs:
            p.terminate()
            p.wait(timeout=2)

if __name__ == "__main__":
    asyncio.run(main())
