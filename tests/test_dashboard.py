from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def test_dashboard_renders_sample_without_errors():
    at = AppTest.from_file(APP, default_timeout=30).run()
    assert not at.exception
    assert [m.value for m in at.metric][-1] == "5"


def test_dashboard_save_button_and_empty_upload_state():
    at = AppTest.from_file(APP, default_timeout=30).run()
    at.button[0].click().run()
    assert not at.exception and "Saved as run 1" in at.success[0].value
    at.radio[0].set_value("Upload log").run()
    assert not at.exception and "begin" in at.info[0].value
