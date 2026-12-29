"""Headerless C-contiguous little-endian tensors, binary codes, static SVG, and reconstructability checks."""

from __future__ import annotations

import math
import re
import struct
import xml.etree.ElementTree as ET
from typing import Any, Mapping, Sequence

from . import errors as E
from .errors import AuditumError

DEFAULT_MAX_TENSOR_BYTES = 256 * 1024 * 1024

# dtype -> (struct_unit_fmt, byte_width, components_per_element, is_float, int_bounds_or_None)
DTYPE_SPECS: dict[str, tuple[str, int, int, bool, tuple[int, int] | None]] = {
    "float16": ("e", 2, 1, True, None),
    "float32": ("f", 4, 1, True, None),
    "float64": ("d", 8, 1, True, None),
    "complex64": ("f", 8, 2, True, None),
    "complex128": ("d", 16, 2, True, None),
    "int8": ("b", 1, 1, False, (-128, 127)),
    "uint8": ("B", 1, 1, False, (0, 255)),
    "int16": ("h", 2, 1, False, (-32768, 32767)),
    "uint16": ("H", 2, 1, False, (0, 65535)),
    "int32": ("i", 4, 1, False, (-2147483648, 2147483647)),
    "uint32": ("I", 4, 1, False, (0, 4294967295)),
}

NUMERIC_DTYPES = frozenset(DTYPE_SPECS.keys())
COMPLEX_DTYPES = frozenset(("complex64", "complex128"))
RECONSTRUCTABLE_STATES = frozenset(("reconstructable_spectral", "invertible_codec_tokens", "unknown"))
EXPLICIT_RECONSTRUCTABLE_STATES = frozenset(("reconstructable_spectral", "invertible_codec_tokens"))

_LOWER_HEX_RE = re.compile(r"^[0-9a-f]+$")
_JSON_STRUCTURED_MIME_RE = re.compile(
    r"^[a-z0-9][a-z0-9!#$&^_.-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\+json$"
)
_FORBIDDEN_SVG_TAGS = frozenset(
    {
        "script",
        "foreignobject",
        "iframe",
        "object",
        "embed",
        "applet",
        "audio",
        "video",
        "animate",
        "animatemotion",
        "animatetransform",
        "set",
        "handler",
        "listener",
    }
)
_DANGEROUS_SVG_URI_RE = re.compile(r"(?:javascript|vbscript|data\s*:\s*(?:text/html|application/)):", re.I)
_CSS_URL_RE = re.compile(r"url\s*\(\s*(['\"]?)(.*?)\1\s*\)", re.I)


def is_json_mime(mime: str) -> bool:
    low = mime.lower()
    return low == "application/json" or bool(_JSON_STRUCTURED_MIME_RE.fullmatch(low))


def dtype_byte_width(dtype: str) -> int:
    spec = DTYPE_SPECS.get(dtype)
    if spec is None:
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, f"Unsupported numeric tensor dtype: {dtype!r}")
    return spec[1]


def expected_tensor_bytes(
    shape: Sequence[int],
    dtype: str,
    *,
    max_bytes: int = DEFAULT_MAX_TENSOR_BYTES,
) -> int:
    """Compute exact C-contiguous byte length with overflow and size-limit guards before allocation."""
    if dtype not in DTYPE_SPECS:
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, f"Unsupported numeric tensor dtype: {dtype!r}")
    if not isinstance(shape, Sequence) or isinstance(shape, (str, bytes, bytearray)):
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Tensor shape must be a sequence of positive integers")
    if not (1 <= len(shape) <= 8):
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Tensor shape must have between 1 and 8 dimensions")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise AuditumError(E.AUDITUM_E_LIMIT_EXCEEDED, "Invalid max_bytes tensor limit")

    byte_width = DTYPE_SPECS[dtype][1]
    total_elems = 1
    for dim in shape:
        if isinstance(dim, bool) or not isinstance(dim, int) or dim < 1:
            raise AuditumError(E.AUDITUM_E_INVALID_LAYER, f"Invalid tensor dimension: {dim!r}")
        if total_elems > max_bytes // max(1, dim):
            raise AuditumError(
                E.AUDITUM_E_LIMIT_EXCEEDED,
                f"Tensor shape {list(shape)} with dtype {dtype} exceeds {max_bytes} byte limit",
            )
        total_elems *= dim
    if total_elems > max_bytes // byte_width:
        raise AuditumError(
            E.AUDITUM_E_LIMIT_EXCEEDED,
            f"Tensor shape {list(shape)} with dtype {dtype} exceeds {max_bytes} byte limit",
        )
    return total_elems * byte_width


def _flatten_values(values: Any, dtype: str) -> list[Any]:
    is_complex = dtype in COMPLEX_DTYPES
    if not isinstance(values, Sequence) or isinstance(values, (str, bytes, bytearray)):
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Tensor values must be a sequence")

    out: list[Any] = []

    def _walk(node: Any) -> None:
        if is_complex and isinstance(node, tuple) and len(node) == 2 and not isinstance(node[0], (list, tuple)):
            out.append(node)
            return
        if isinstance(node, (list, tuple)):
            if is_complex and len(node) == 2 and all(
                not isinstance(x, bool) and isinstance(x, (int, float)) for x in node
            ):
                # Could be a 1D list of 2 numbers vs a single complex pair; handled by caller shape length.
                out.append(node)
                return
            for item in node:
                _walk(item)
            return
        out.append(node)

    if is_complex:
        # Handle either flat list of complex / (re, im) pairs OR nested arrays matching shape.
        def _walk_complex(node: Any, depth_remaining: int) -> None:
            if depth_remaining == 0:
                out.append(node)
                return
            if not isinstance(node, (list, tuple)):
                raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Complex tensor nesting mismatch")
            for item in node:
                _walk_complex(item, depth_remaining - 1)

        # If caller gave flat sequence of elements directly, accept it without recursion.
        if all(
            isinstance(x, complex)
            or (
                isinstance(x, (list, tuple))
                and len(x) == 2
                and all(not isinstance(c, bool) and isinstance(c, (int, float)) for c in x)
            )
            for x in values
        ):
            return list(values)
        _walk(values)
        return out

    _walk(values)
    return out


def _reshape(flat: list[Any], shape: Sequence[int]) -> list[Any]:
    if len(shape) == 1:
        return flat
    stride = 1
    for d in shape[1:]:
        stride *= d
    return [
        _reshape(flat[i * stride : (i + 1) * stride], shape[1:])
        for i in range(shape[0])
    ]


def encode_tensor(
    values: Sequence[Any],
    shape: Sequence[int],
    dtype: str,
    *,
    max_bytes: int = DEFAULT_MAX_TENSOR_BYTES,
) -> bytes:
    """Encode finite values into headerless C-contiguous little-endian bytes."""
    expected = expected_tensor_bytes(shape, dtype, max_bytes=max_bytes)
    unit_fmt, byte_width, comps, is_float, bounds = DTYPE_SPECS[dtype]
    elem_count = expected // byte_width

    if dtype in COMPLEX_DTYPES:
        # Support flat list of complex/(re,im) OR nested list matching shape
        flat: list[Any] = []
        if len(values) == elem_count and all(
            isinstance(x, complex)
            or (
                isinstance(x, (list, tuple))
                and len(x) == 2
                and all(not isinstance(c, bool) and isinstance(c, (int, float)) for c in x)
            )
            for x in values
        ):
            flat = list(values)
        else:
            def _extract_nested(node: Any, dims: Sequence[int]) -> None:
                if not dims:
                    flat.append(node)
                    return
                if not isinstance(node, (list, tuple)) or len(node) != dims[0]:
                    raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Tensor nested shape mismatch")
                for sub in node:
                    _extract_nested(sub, dims[1:])

            _extract_nested(values, shape)
    else:
        flat = _flatten_values(values, dtype)

    if len(flat) != elem_count:
        raise AuditumError(
            E.AUDITUM_E_INVALID_LAYER,
            f"Tensor element count {len(flat)} does not match shape {list(shape)} ({elem_count})",
        )

    if dtype in COMPLEX_DTYPES:
        scalars: list[float] = []
        for item in flat:
            if isinstance(item, complex):
                re_v, im_v = item.real, item.imag
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                re_v, im_v = item[0], item[1]
            else:
                raise AuditumError(
                    E.AUDITUM_E_INVALID_LAYER,
                    f"Complex tensor element must be complex or (real, imag) pair, got {type(item).__name__}",
                )
            for comp in (re_v, im_v):
                if isinstance(comp, bool) or not isinstance(comp, (int, float)):
                    raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Complex tensor component must be a finite number")
                try:
                    fv = float(comp)
                    if not math.isfinite(fv):
                        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Tensor contains non-finite value")
                    packed = struct.pack(f"<{unit_fmt}", fv)
                except OverflowError as exc:
                    raise AuditumError(E.AUDITUM_E_INVALID_LAYER, f"Value overflows {dtype}") from exc
                unpacked = struct.unpack(f"<{unit_fmt}", packed)[0]
                if not math.isfinite(unpacked):
                    raise AuditumError(E.AUDITUM_E_INVALID_LAYER, f"Value overflows {dtype}")
                scalars.append(unpacked)
        return struct.pack(f"<{len(scalars)}{unit_fmt}", *scalars)

    if is_float:
        floats: list[float] = []
        for item in flat:
            if isinstance(item, bool) or not isinstance(item, (int, float)):
                raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Float tensor must contain finite numbers")
            try:
                fv = float(item)
                if not math.isfinite(fv):
                    raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Float tensor contains non-finite value")
                packed = struct.pack(f"<{unit_fmt}", fv)
            except OverflowError as exc:
                raise AuditumError(E.AUDITUM_E_INVALID_LAYER, f"Value overflows {dtype}") from exc
            unpacked = struct.unpack(f"<{unit_fmt}", packed)[0]
            if not math.isfinite(unpacked):
                raise AuditumError(E.AUDITUM_E_INVALID_LAYER, f"Value overflows {dtype}")
            floats.append(unpacked)
        return struct.pack(f"<{len(floats)}{unit_fmt}", *floats)

    assert bounds is not None
    lo, hi = bounds
    ints: list[int] = []
    for item in flat:
        if isinstance(item, bool) or not isinstance(item, int):
            raise AuditumError(E.AUDITUM_E_INVALID_LAYER, f"Integer tensor {dtype} requires integer values")
        if item < lo or item > hi:
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"Integer value {item} out of range [{lo}, {hi}] for {dtype}",
            )
        ints.append(item)
    return struct.pack(f"<{len(ints)}{unit_fmt}", *ints)


def decode_tensor(
    raw: bytes | bytearray | memoryview,
    shape: Sequence[int],
    dtype: str,
    *,
    max_bytes: int = DEFAULT_MAX_TENSOR_BYTES,
    flat: bool = False,
) -> list[Any]:
    """Decode and validate headerless C-contiguous little-endian tensor bytes."""
    expected = expected_tensor_bytes(shape, dtype, max_bytes=max_bytes)
    if len(raw) != expected:
        raise AuditumError(
            E.AUDITUM_E_INVALID_LAYER,
            f"Tensor byte length mismatch for {dtype} {list(shape)}: expected {expected}, got {len(raw)}",
        )
    unit_fmt, byte_width, comps, is_float, _ = DTYPE_SPECS[dtype]
    elem_count = expected // byte_width
    unpacked = struct.unpack(f"<{elem_count * comps}{unit_fmt}", raw)
    if is_float and any(not math.isfinite(v) for v in unpacked):
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, f"Tensor {dtype} contains non-finite IEEE-754 value")
    if dtype in COMPLEX_DTYPES:
        flat_vals: list[Any] = [
            complex(unpacked[2 * i], unpacked[2 * i + 1]) for i in range(elem_count)
        ]
    else:
        flat_vals = list(unpacked)
    return flat_vals if flat or len(shape) == 1 else _reshape(flat_vals, shape)


def validate_tensor_bytes(
    raw: bytes | bytearray | memoryview,
    shape: Sequence[int],
    dtype: str,
    *,
    max_bytes: int = DEFAULT_MAX_TENSOR_BYTES,
) -> int:
    """Validate exact shape*dtype byte count and IEEE-754 finiteness without reshaping."""
    expected = expected_tensor_bytes(shape, dtype, max_bytes=max_bytes)
    if len(raw) != expected:
        raise AuditumError(
            E.AUDITUM_E_INVALID_LAYER,
            f"Tensor byte length mismatch for {dtype} {list(shape)}: expected {expected}, got {len(raw)}",
        )
    unit_fmt, byte_width, comps, is_float, _ = DTYPE_SPECS[dtype]
    if is_float:
        elem_count = expected // byte_width
        unpacked = struct.unpack(f"<{elem_count * comps}{unit_fmt}", raw)
        if any(not math.isfinite(v) for v in unpacked):
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"Tensor {dtype} contains non-finite IEEE-754 value (NaN/Inf)",
            )
    return expected


def validate_binary_code_bytes(raw: bytes | bytearray | memoryview, binary_code: Mapping[str, Any]) -> None:
    """Validate non-executable binary_code feature payload against stride and hex rules."""
    if not isinstance(binary_code, Mapping) or binary_code.get("executable") is not False:
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "binary_code must declare executable: false")
    encoding = binary_code.get("encoding")
    stride = binary_code.get("record_stride_bytes")
    if stride is not None and (isinstance(stride, bool) or not isinstance(stride, int) or stride < 1):
        raise ValueError(
            f"binary_code record_stride_bytes must be a positive integer >= 1, got {stride!r}"
        )
    data = bytes(raw)
    if not data:
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "binary_code payload must be non-empty")
    if encoding == "raw_binary":
        if stride is not None and len(data) % stride != 0:
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"binary_code raw_binary length {len(data)} is not a multiple of stride {stride}",
            )
    elif encoding == "hex_utf8":
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "binary_code hex_utf8 must be valid UTF-8") from exc
        if len(text) % 2 != 0 or not _LOWER_HEX_RE.fullmatch(text):
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                "binary_code hex_utf8 must contain an even count of strict lowercase hex digits",
            )
        byte_len = len(text) // 2
        if stride is not None and byte_len % stride != 0:
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"binary_code hex_utf8 byte length {byte_len} is not a multiple of stride {stride}",
            )
    else:
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, f"Unsupported binary_code encoding: {encoding!r}")


def _local_xml_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    if ":" in tag:
        return tag.rsplit(":", 1)[1].lower()
    return tag.lower()


def validate_static_svg(raw: bytes | bytearray | memoryview) -> None:
    """Strict static-SVG validator rejecting scripts, event handlers, foreignObject, and external refs."""
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "SVG visual feature must be valid UTF-8") from exc
    if text.startswith("\ufeff"):
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "SVG visual feature must not carry a UTF-8 BOM")
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper or "<?XML-STYLESHEET" in upper:
        raise AuditumError(
            E.AUDITUM_E_INVALID_LAYER,
            "Static SVG must not contain DOCTYPE, ENTITY, or xml-stylesheet directives",
        )
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, f"Malformed SVG XML: {exc}") from exc
    if _local_xml_name(root.tag) != "svg":
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Static SVG root element must be <svg>")

    for elem in root.iter():
        lname = _local_xml_name(elem.tag)
        if lname in _FORBIDDEN_SVG_TAGS:
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"Static SVG forbids <{lname}> element",
            )
        if lname == "style" and elem.text:
            if _DANGEROUS_SVG_URI_RE.search(elem.text) or "@import" in elem.text.lower():
                raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Static SVG <style> forbids external imports or scripts")
            for _, target in _CSS_URL_RE.findall(elem.text):
                if not target.strip().startswith("#"):
                    raise AuditumError(
                        E.AUDITUM_E_INVALID_LAYER,
                        f"Static SVG <style> forbids external url({target!r})",
                    )
        for attr_name, attr_val in elem.attrib.items():
            aname = _local_xml_name(attr_name)
            val = attr_val.strip()
            if aname.startswith("on"):
                raise AuditumError(
                    E.AUDITUM_E_INVALID_LAYER,
                    f"Static SVG forbids event handler attribute {aname!r}",
                )
            if _DANGEROUS_SVG_URI_RE.search(val):
                raise AuditumError(
                    E.AUDITUM_E_INVALID_LAYER,
                    f"Static SVG forbids script/HTML URI in attribute {aname!r}",
                )
            if aname in ("href", "src", "action", "formaction"):
                if not val.startswith("#"):
                    raise AuditumError(
                        E.AUDITUM_E_INVALID_LAYER,
                        f"Static SVG forbids external {aname!r} target {val!r}",
                    )
            if aname == "style":
                if "@import" in val.lower():
                    raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Static SVG style forbids @import")
                for _, target in _CSS_URL_RE.findall(val):
                    if not target.strip().startswith("#"):
                        raise AuditumError(
                            E.AUDITUM_E_INVALID_LAYER,
                            f"Static SVG style forbids external url({target!r})",
                        )


def effective_reconstructability(feature_ref: Mapping[str, Any]) -> str:
    """Resolve effective 5-state reconstructability while keeping v1.0-draft2 embeddings backward compatible."""
    declared = feature_ref.get("reconstructability")
    if isinstance(declared, str):
        return declared
    dtype = feature_ref.get("dtype")
    rclass = feature_ref.get("representation_class")
    mime = str(feature_ref.get("mime", ""))
    spectral = feature_ref.get("spectral") if isinstance(feature_ref.get("spectral"), Mapping) else None
    codec_space = (
        feature_ref.get("codec_space") if isinstance(feature_ref.get("codec_space"), Mapping) else None
    )
    if dtype in COMPLEX_DTYPES:
        return "reconstructable_spectral"
    if spectral is not None and spectral.get("phase_preserved") is True:
        return "reconstructable_spectral"
    if codec_space is not None and codec_space.get("decoder_available_publicly") is True:
        return "invertible_codec_tokens"
    if dtype == "json":
        return "non_invertible_summary"
    if rclass == "structured_json" and dtype is None and is_json_mime(mime):
        return "non_invertible_summary"
    if dtype is None and rclass is None and is_json_mime(mime):
        return "non_invertible_summary"
    if rclass is None and isinstance(feature_ref.get("embedding_space"), Mapping) and dtype not in COMPLEX_DTYPES:
        return "non_invertible_summary"
    return "unknown"


_FREQ_AXIS_NAMES = frozenset(
    ("frequency", "freq", "freq_bin", "freq_bins", "mel", "mel_bin", "mel_bins", "bin", "bins", "band", "bands", "cqt", "chroma")
)


def _tensor_frequency_axis_bins(feature_ref: Mapping[str, Any]) -> int | None:
    tensor = feature_ref.get("tensor")
    if not isinstance(tensor, Mapping):
        return None
    shape = tensor.get("shape")
    axes = tensor.get("axes")
    if not isinstance(shape, list) or not shape:
        return None
    if isinstance(axes, list) and len(axes) == len(shape):
        for ax, dim in zip(axes, shape):
            ax_low = str(ax).lower()
            if ax_low in _FREQ_AXIS_NAMES or any(
                tok in ax_low for tok in ("freq", "mel", "bin", "band", "cqt", "chroma")
            ):
                return int(dim)
    if len(shape) >= 2:
        return int(shape[-1])
    return None


def _embedding_axis_dim(tensor: Mapping[str, Any]) -> int | None:
    shape = tensor.get("shape")
    if not isinstance(shape, list) or not shape:
        return None
    axes = tensor.get("axes")
    if isinstance(axes, list) and len(axes) == len(shape):
        for ax, dim in zip(axes, shape):
            if str(ax).lower() in ("dim", "dims", "dimension", "dimensions", "embedding", "embed", "channel", "features"):
                return int(dim)
    return int(shape[-1])


def validate_feature_reconstructability(feature_ref: Mapping[str, Any]) -> str:
    """Reject contradictory feature metadata and self-contradictory reconstructability labels."""
    declared = feature_ref.get("reconstructability")
    dtype = feature_ref.get("dtype")
    rclass = feature_ref.get("representation_class")
    mime = str(feature_ref.get("mime", ""))
    tensor = feature_ref.get("tensor") if isinstance(feature_ref.get("tensor"), Mapping) else None
    spectral = feature_ref.get("spectral") if isinstance(feature_ref.get("spectral"), Mapping) else None
    codec_space = feature_ref.get("codec_space") if isinstance(feature_ref.get("codec_space"), Mapping) else None
    emb_space = (
        feature_ref.get("embedding_space") if isinstance(feature_ref.get("embedding_space"), Mapping) else None
    )

    # 1. structured_json cannot carry numeric/binary/complex dtype or non-JSON MIME
    if rclass == "structured_json":
        if dtype is not None and dtype != "json":
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"structured_json representation_class contradicts dtype {dtype!r}",
            )
        if not is_json_mime(mime):
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"structured_json representation_class requires JSON MIME, got {mime!r}",
            )

    # 2. embedding_space cannot use complex dtypes or contradict tensor.shape
    if emb_space is not None:
        if dtype in COMPLEX_DTYPES:
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"embedding_space cannot use complex dtype {dtype!r}",
            )
        if tensor is not None:
            shape = tensor.get("shape")
            if isinstance(shape, list) and shape:
                emb_dim = _embedding_axis_dim(tensor)
                if emb_dim is not None and emb_dim != emb_space.get("dimensions"):
                    raise AuditumError(
                        E.AUDITUM_E_INVALID_LAYER,
                        f"tensor.shape ({shape}) contradicts embedding_space.dimensions ({emb_space.get('dimensions')})",
                    )

    # 3. spectral_tensor frequency bin cross-checks (spectral.n_bins, spectral.bands_hz vs tensor.shape)
    shape_freq_bins = _tensor_frequency_axis_bins(feature_ref)
    declared_n_bins = (
        spectral.get("n_bins")
        if (spectral is not None and isinstance(spectral.get("n_bins"), int) and not isinstance(spectral.get("n_bins"), bool))
        else None
    )
    bands_hz = spectral.get("bands_hz") if (spectral is not None and isinstance(spectral.get("bands_hz"), list)) else None
    bands_len = len(bands_hz) if bands_hz is not None else None

    if declared_n_bins is not None and bands_len is not None and declared_n_bins != bands_len:
        raise AuditumError(
            E.AUDITUM_E_INVALID_LAYER,
            f"spectral.n_bins ({declared_n_bins}) contradicts spectral.bands_hz length ({bands_len})",
        )
    if (rclass == "spectral_tensor" or spectral is not None) and shape_freq_bins is not None:
        if declared_n_bins is not None and declared_n_bins != shape_freq_bins:
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"spectral.n_bins ({declared_n_bins}) contradicts tensor frequency axis ({shape_freq_bins})",
            )
        if bands_len is not None and bands_len != shape_freq_bins:
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"spectral.bands_hz length ({bands_len}) contradicts tensor frequency axis ({shape_freq_bins})",
            )

    # 4. Self-contradiction rejections on reconstructability
    if declared in ("non_invertible_summary", "low_res_spectral"):
        if dtype in COMPLEX_DTYPES:
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"Phase-bearing {dtype} feature cannot be labeled {declared}",
            )
        if spectral is not None and spectral.get("phase_preserved") is True:
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"Phase-preserved spectral feature cannot be labeled {declared}",
            )
        if (rclass == "codec_tokens" or codec_space is not None) and (
            codec_space is not None and codec_space.get("decoder_available_publicly") is True
        ):
            raise AuditumError(
                E.AUDITUM_E_INVALID_LAYER,
                f"Public-decoder codec_tokens feature cannot be labeled {declared}",
            )
    if declared == "non_invertible_summary" and spectral is not None:
        sr = spectral.get("sample_rate_hz")
        hop = spectral.get("hop_samples")
        # Prefer actual tensor.shape frequency-axis bin count over declared metadata
        actual_bins = (
            shape_freq_bins
            if shape_freq_bins is not None
            else (declared_n_bins if declared_n_bins is not None else bands_len)
        )
        if (
            isinstance(sr, (int, float))
            and not isinstance(sr, bool)
            and sr > 0
            and isinstance(hop, int)
            and not isinstance(hop, bool)
            and hop > 0
            and actual_bins is not None
        ):
            hop_ms = (hop / float(sr)) * 1000.0
            if hop_ms <= 30.0 and actual_bins >= 32:
                raise AuditumError(
                    E.AUDITUM_E_INVALID_LAYER,
                    f"High-resolution spectral feature (hop={hop_ms:.2f}ms <= 30ms, bins={actual_bins} >= 32) "
                    "cannot be labeled non_invertible_summary",
                )
    return effective_reconstructability(feature_ref)
