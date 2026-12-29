from kernelguard import daemon as d
from kernelguard import doctor
from kernelguard.doctor import FAIL, OK, WARN, Check


def headers(tmp_path):
    return doctor.check_kernel_headers(
        "6.6.0", modules=str(tmp_path / "modules"),
        kheaders=str(tmp_path / "kheaders.tar.xz"), tmp=str(tmp_path / "tmp"))


def test_kernel_headers_missing(tmp_path):
    c = headers(tmp_path)
    assert c.status == FAIL and "linux-headers-6.6.0" in c.detail


def test_kernel_headers_from_build_dir(tmp_path):
    (tmp_path / "modules" / "6.6.0" / "build").mkdir(parents=True)
    assert headers(tmp_path).status == OK


def test_kernel_headers_from_loaded_kheaders(tmp_path):
    (tmp_path / "kheaders.tar.xz").write_bytes(b"")
    assert headers(tmp_path).status == OK


def test_kernel_headers_unpacked_by_bcc(tmp_path):
    (tmp_path / "tmp" / "kheaders-6.6.0").mkdir(parents=True)
    assert headers(tmp_path).status == OK


def test_kernel_headers_module_installed(tmp_path):
    """WSL2: kheaders.ko is installed but not loaded; bcc loads it itself."""
    ko = tmp_path / "modules" / "6.6.0" / "kernel" / "kernel"
    ko.mkdir(parents=True)
    (ko / "kheaders.ko.zst").write_bytes(b"")
    c = headers(tmp_path)
    assert c.status == OK and "kheaders.ko" in c.detail


def test_btf(tmp_path):
    btf = tmp_path / "vmlinux"
    assert doctor.check_btf(str(btf)).status == WARN
    btf.write_bytes(b"")
    assert doctor.check_btf(str(btf)).status == OK


def test_cgroup(tmp_path):
    assert doctor.check_cgroup(str(tmp_path)).status == WARN
    (tmp_path / "cgroup.controllers").write_text("")
    assert doctor.check_cgroup(str(tmp_path)).status == OK


def test_bpf_lsm(tmp_path):
    lsm = tmp_path / "lsm"
    lsm.write_text("capability,bpf")
    assert doctor.check_bpf_lsm(lsm_list=str(lsm)).status == OK
    lsm.write_text("capability,selinux")
    c = doctor.check_bpf_lsm(lsm_list=str(lsm))
    assert c.status == WARN and "audit-only" in c.detail
    missing = str(tmp_path / "missing")
    c = doctor.check_bpf_lsm(lsm_list=missing, cmdline=missing, configs=[missing])
    assert c.status == WARN and "cannot tell" in c.detail


def run_report(checks):
    lines = []
    return doctor.report(checks, out=lines.append), lines


def test_report_exit_codes_and_summary():
    code, lines = run_report([Check("a", OK, "x"), Check("b", OK, "y")])
    assert code == 0 and "monitor and block" in lines[-1]
    code, lines = run_report([Check("a", OK, "x"), Check("b", WARN, "y")])
    assert code == 0 and "[WARN]" in lines[1] and "can monitor" in lines[-1]
    code, lines = run_report([Check("a", FAIL, "x"), Check("b", WARN, "y")])
    assert code == 1 and "[FAIL]" in lines[0] and "cannot run" in lines[-1]


def test_cli_check_needs_no_target(monkeypatch):
    args = d._parse_args(["--check"])
    assert args.check
    monkeypatch.setattr(doctor, "run_checks", lambda: [Check("a", FAIL, "x")])
    assert d.main(["--check"]) == 1
