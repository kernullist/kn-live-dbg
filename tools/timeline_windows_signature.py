"""Verify a Windows PE signature on the reference retained in one archived image-load event."""
import uuid

from image_approval_policy import DECODE
from owned_module_benchmark import sha
from retained_corpus import visit_original
from saved_etl_comparison import digest, local_path
from windows_pe_trust import verify_image, volume_path_for
from windows_private_archive import private_archive_stream, verify_pending_file


SCHEMA = "kn.timeline_windows_signature.v1"


def arguments(parser, argv):
    parser.add_argument("--signer-sha256", type=digest, required=True, help="independently trusted SHA-256 of the leaf certificate DER")
    parser.add_argument("--revocation", choices=("cached_chain", "none"), required=True, help="Windows cache-only revocation policy")
    parser.add_argument("--catalog", help="explicit catalog file for member verification (default: primary embedded signature)")
    parser.add_argument("--catalog-sha256", type=digest, help="independently pinned whole-file SHA-256 of that catalog")
    args = parser.parse_args(argv)
    if (args.catalog is None) != (args.catalog_sha256 is None):
        parser.error("--catalog and --catalog-sha256 must be supplied together")
    return args


def assess(args, reader_pin, case_pin, case, marker, facts, extent, stream_edge):
    policy = dict(kind="embedded", revocation=args.revocation, signer_certificate_sha256=args.signer_sha256)
    catalog = None
    if args.catalog is not None:
        catalog = local_path(args.catalog)
        policy.update(kind="catalog", catalog_sha256=args.catalog_sha256)

    # Native replay authenticated the current store's owner, ACL, root identity and encryption policy.
    # Bind the scratch file to that same policy and to the volume path of the still-held marker.
    marker.seek(0)
    raw = marker.read(4097)
    if len(raw) > 4096 or sha(raw) != facts["current_store_policy_sha256"]:
        raise ValueError("current store policy differs")
    store = DECODE(raw)
    if store["schema"] != "kn.evidence_private_store.v1" or store["policy"] not in (
            "kn.current_principal_acl.v1", "kn.current_principal_efs.v1"):
        raise ValueError("unknown current store policy")
    protection = dict(owner_sid=store["owner_sid"], efs_required=store["policy"] == "kn.current_principal_efs.v1")
    pin = facts["reference_sha256"]

    def open_image(stack, files):
        parent = volume_path_for(files, marker).parent
        files.parents(stack, parent, set(), share_directory_writes=False)
        path = parent / (".kn-signature-" + uuid.uuid4().hex + ".knstreamref")
        copy = stack.enter_context(private_archive_stream(files, path, protection, temporary=True))
        visit_original(case, pin, extent, copy.write)
        copy.flush()
        verify_pending_file(files, copy, protection)
        # WinTrust gets the same exclusive handle that received the authenticated member bytes.
        return copy.raw, str(path), extent[1]

    signature = verify_image(open_image, pin, catalog, policy)
    verified = signature["status"] == "verified"
    status = "verified" if verified else "unresolved"
    if signature["status"] == "signer_certificate_mismatch":
        status = "different_signer"
    report = dict(schema=SCHEMA, status=status, reason=signature["status"], reference_trust="R-retained",
                  debugger_sha256=reader_pin, package_sha256=case_pin, observation=facts,
                  windows_publisher=signature, signature_scope="authenticode_pe_image", trust_evaluated_at="replay",
                  signature_verified_stream_edge=stream_edge if verified else None)
    return report, int(status == "unresolved")
