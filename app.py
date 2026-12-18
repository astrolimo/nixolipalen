# app.py — Nexora launcher (panel or relay backend)
# ROLE=panel (default): control plane. ROLE=backend: relay only.
import os

ROLE = os.environ.get("ROLE", "panel").strip().lower()

if ROLE == "backend":
    from backend import app
else:
    from main import app   # ← main اینجا به‌عنوان ماژول لود می‌شود (نه __main__)

if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT") or os.environ.get("SERVER_PORT") or 8000)
    config = uvicorn.Config(
        app,
        host="0.0.0.0",
        port=port,
        server_header=False,
        log_level="warning",
        access_log=False,
    )
    config.load()
    if ROLE != "backend":
        try:
            import tg_mux
            if tg_mux.attach_mux(app, config):
                print("tg-route: single-port mux enabled")
        except Exception as exc:
            print("tg-route mux skipped:", exc)
    print(f"Nexora {ROLE} starting on 0.0.0.0:{port}")
    uvicorn.Server(config).run()
