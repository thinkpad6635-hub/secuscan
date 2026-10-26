"""Development entry point: starts the SecuScan Flask server on 127.0.0.1:5000."""

from backend.app import create_app
from backend.app.serving import SecuScanRequestHandler

app = create_app()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=app.config.get("DEBUG", False),
        request_handler=SecuScanRequestHandler,
    )
