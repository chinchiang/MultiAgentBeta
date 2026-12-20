import os

import pytest


@pytest.fixture
def isolated_git(monkeypatch):
    """No GIT_* variable of the process that started pytest reaches the git a test runs in a throwaway repository.

    A pre-commit hook gets GIT_INDEX_FILE, under git commit -a the absolute path of this commit's index, and git -c
    passes its settings in GIT_CONFIG_PARAMETERS; inherited, the throwaway repository's git would write into this
    checkout's index or take on those settings. Tests that read this checkout's own index (test_bilingual_docs,
    test_architecture_docs, test_every_tracked_text_file_keeps_one_line_ending) keep GIT_INDEX_FILE and do not use it."""
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        monkeypatch.delenv(name)
