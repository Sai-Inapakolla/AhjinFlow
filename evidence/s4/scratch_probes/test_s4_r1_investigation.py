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
        async with httpx.AsyncClient(timeout=3.5) as client:
            await client.post("http://127.0.0.1:8080/admin/limiter?enabled=false")
            
            print("=========================================================================================")
            print("  S4-R1 BOTTLENECK & BOUNDARY INVESTIGATION (160 to 220 RPS)")
            print("=========================================================================================")
            
            for config_rps in [160, 170, 180, 190, 200, 210, 220]:
                tick_records = []
                interval = 1.0 / config_rps
                nom_ratio = 20.0 / config_rps  # Maintain exact 20 RPS nominal
                
                t_tick_start = time.time()
                t_end = t_tick_start + 10.0
                tasks = []
                
                async def send_req(c_id):
                    t0 = time.time()
                    try:
                        res = await client.post(
                            "http://127.0.0.1:8080/order",
                            json={"item": "SKU-R1", "ts": t0},
                            headers={"X-Client-ID": c_id},
                            timeout=3.0
                        )
                        d = res.json() if res.status_code == 200 else {}
                        tick_records.append({
                            "latency": time.time() - t0,
                            "status": res.status_code,
                            "client_id": c_id,
                            "q_wait": d.get("queue_wait_ms", 0.0),
                            "self_time": d.get("self_time_ms", 0.0)
                        })
                    except Exception as e:
                        tick_records.append({
                            "latency": time.time() - t0,
                            "status": 0,
                            "client_id": c_id,
                            "q_wait": 0.0,
                            "self_time": 0.0,
                            "err": str(e)
                        })

                # Bounded open-loop scheduler
                t_next = time.time()
                while time.time() < t_end:
                    c_id = "standard_user" if np.random.rand() < nom_ratio else "bulk_worker"
                    tasks.append(asyncio.create_task(send_req(c_id)))
                    t_next += interval
                    now = time.time()
                    sleep_dur = t_next - now
                    if sleep_dur > 0:
                        await asyncio.sleep(sleep_dur)
                    elif sleep_dur < -0.05:  # behind by more than 50ms: reset target to avoid flood burst
                        t_next = now

                await asyncio.gather(*tasks)
                actual_dur = time.time() - t_tick_start
                achieved_rps = len(tick_records) / actual_dur

                nom = [r for r in tick_records if r["client_id"] == "standard_user"]
                bulk = [r for r in tick_records if r["client_id"] == "bulk_worker"]

                nom_200 = sum(1 for r in nom if r["status"] == 200)
                nom_429 = sum(1 for r in nom if r["status"] == 429)
                nom_def = sum(1 for r in nom if r["status"] in (500, 502, 503, 504, 0))
                
                bulk_200 = sum(1 for r in bulk if r["status"] == 200)
                bulk_429 = sum(1 for r in bulk if r["status"] == 429)

                nom_lats = [min(3000.0, r["latency"]*1000) if r["status"] == 200 else 3000.0 for r in nom]
                p50 = np.percentile(nom_lats, 50) if nom_lats else 0
                p95 = np.percentile(nom_lats, 95) if nom_lats else 0
                q_p95 = np.percentile([r["q_wait"] for r in nom if r["status"] == 200], 95) if any(r["status"] == 200 for r in nom) else 0

                n_adm_nom = len(nom) - nom_429
                r = nom_def / max(n_adm_nom, 1) if n_adm_nom > 0 else 0
                G = min(1.0, nom_200 / max(min(len(nom), 250), 1))
                is_breach = (r >= 0.05) or (p95 > 346.68) or (G < 0.90)

                print(f"Config {config_rps:3d} | Achieved {achieved_rps:5.1f} RPS | Nom {nom_200:3d}/{len(nom):3d} (429={nom_429:2d}, def={nom_def:2d}) | Bulk 429={bulk_429:3d} | P95={p95:6.1f}ms | Q_wait={q_p95:5.1f}ms | G={G:.3f} | Breach={is_breach}")
                await asyncio.sleep(1.0)
    finally:
        for p in procs:
            p.terminate()
            p.wait(timeout=2)

if __name__ == "__main__":
    asyncio.run(main())
