#!/usr/bin/env python3
"""Verify the standalone SVG assets used by the public documentation."""

from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

SVG_NS = "http://www.w3.org/2000/svg"
LOCAL_ID = r"#[a-zA-Z_][\w.-]*"


def check(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    without_ns = re.sub(r'\bxmlns\s*=\s*(["\'])http://www\.w3\.org/2000/svg\1', "", source)
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b|<\?xml-stylesheet\b|https?://", without_ns, re.I):
        raise ValueError(f"{path}: forbidden XML declaration or external URL")
    root = ET.fromstring(source)
    title = root.find(f"{{{SVG_NS}}}title")
    if (root.tag != f"{{{SVG_NS}}}svg" or not root.get("viewBox", "").strip()
            or title is None or not "".join(title.itertext()).strip()):
        raise ValueError(f"{path}: expected an SVG with viewBox and a non-empty title")
    for element in root.iter():
        namespace, _, tag = element.tag.rpartition("}")
        if namespace != f"{{{SVG_NS}" or tag.lower() in {"script", "foreignobject"}:
            raise ValueError(f"{path}: forbidden element {element.tag}")
        for key, value in element.attrib.items():
            name = key.rsplit("}", 1)[-1].lower()
            if name.startswith("on") or (name in {"href", "src", "base"} and not re.fullmatch(LOCAL_ID, value)):
                raise ValueError(f"{path}: forbidden attribute {key}")
        decoded = " ".join((*element.attrib.values(), element.text or ""))
        if (re.search(r"https?://|@\s*(?:import|font-face)\b", decoded, re.I)
                or any(not re.fullmatch(LOCAL_ID, url.strip(" \t\r\n\"'"))
                       for url in re.findall(r"\burl\s*\(([^)]*)\)", decoded, re.I))):
            raise ValueError(f"{path}: non-local CSS or URL reference")


def main() -> int:
    assets = Path(__file__).resolve().parents[1] / "assets"
    try:
        for name in ("banner", "icon", "logo", "workflow"):
            check(assets / f"{name}.svg")
    except (OSError, ValueError, ET.ParseError) as exc:
        print(f"svg-check: {exc}", file=sys.stderr)
        return 1
    print("svg-check: PASS (banner, icon, logo, workflow)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
