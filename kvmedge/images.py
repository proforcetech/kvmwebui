"""Docker images in detail, for the root agent: what's in one, new names for it, and whether its tag has moved on.

An image's detail is Docker's inspect and history: its tags and digests,
platform, size, command and ports, and its layers with the step that made
each. A tag is checked for updates by asking the registry, through Docker's
distribution endpoint, which image the tag names now, and comparing that
digest with the ones the local image was pulled as. Docker answers with the
registry logins KVM Edge keeps, when there's one for the registry.
"""

from concurrent.futures import ThreadPoolExecutor
import re
import urllib.parse

from .docker import IMAGE_ID, REFERENCE, DockerError, check_image, split_reference

MAX_LAYERS = 200
MAX_CHECKS = 30
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")


def need(condition, message):
    if not condition:
        raise DockerError(message)


def quoted(image):
    return urllib.parse.quote(image, safe=":@/")


def detail(docker, image):
    """An image's tags, digests, platform, settings, layers and the containers that use it."""
    check_image(image)
    found = docker.request("GET", f"/images/{quoted(image)}/json")
    history = docker.request("GET", f"/images/{quoted(image)}/history") or []
    config = found.get("Config") or {}
    users = sorted(docker.name(item) for item in docker.request("GET", "/containers/json", {"all": "1"}) or []
                   if item.get("ImageID") == found.get("Id"))
    return {"image": {
        "id": found.get("Id"), "tags": [tag for tag in found.get("RepoTags") or [] if tag != "<none>:<none>"],
        "digests": found.get("RepoDigests") or [], "created": found.get("Created"), "size": found.get("Size"),
        "platform": "/".join(part for part in (found.get("Os"), found.get("Architecture"), found.get("Variant")) if part),
        "author": found.get("Author") or None,
        "entrypoint": config.get("Entrypoint"), "command": config.get("Cmd"), "workdir": config.get("WorkingDir") or None,
        "user": config.get("User") or None, "ports": sorted((config.get("ExposedPorts") or {}).keys()),
        "volumes": sorted((config.get("Volumes") or {}).keys()), "env": config.get("Env") or [],
        "labels": config.get("Labels") or {},
        "layers": [{"created": item.get("Created"), "size": item.get("Size") or 0,
                    "step": (item.get("CreatedBy") or "").removeprefix("/bin/sh -c #(nop) ").strip()[:500],
                    "comment": item.get("Comment") or None} for item in history[:MAX_LAYERS]],
        "usedBy": users,
    }}


def tag(docker, image, reference):
    """Give an image another name, such as registry.example.com/app:2.1, to push it there or pin it."""
    check_image(image)
    need(isinstance(reference, str) and REFERENCE.fullmatch(reference) and not IMAGE_ID.fullmatch(reference),
         "Name it as repository:tag, such as registry.example.com/team/app:2.1.")
    repository, version = split_reference(reference)
    need(not version or TAG.fullmatch(version), "A tag is letters, digits, _, . and -, up to 128 characters.")
    docker.request("POST", f"/images/{quoted(image)}/tag", {"repo": repository, "tag": version or "latest"})
    docker.log(f"Docker image {image} tagged {repository}:{version or 'latest'}")
    return {"message": f"Tagged it {repository}:{version or 'latest'}.", "notes": []}


def registry_of(reference):
    """The registry a reference is pulled from: its first part when that looks like a host, or Docker Hub."""
    first, _, rest = reference.partition("/")
    return first if rest and ("." in first or ":" in first or first == "localhost") else "docker.io"


def check_one(docker, reference, digests, auth):
    try:
        headers = {"X-Registry-Auth": auth(reference)} if auth else {}
        found = docker.request("GET", f"/distribution/{quoted(reference)}/json", timeout=20, headers=headers)
    except DockerError as error:
        return {"status": "unknown", "error": str(error)}
    remote = (found.get("Descriptor") or {}).get("digest")
    if not remote:
        return {"status": "unknown", "error": "The registry didn't say which image the tag names."}
    local = {digest.partition("@")[2] for digest in digests}
    if not local:
        return {"status": "unknown", "error": "It wasn't pulled from a registry, so there's nothing to compare."}
    return {"status": "current" if remote in local else "newer", "digest": remote}


def check_updates(docker, auth=None):
    """For each tag on this host, whether its registry has a newer image under it now."""
    images = docker.request("GET", "/images/json") or []
    wanted = [(tag, image.get("RepoDigests") or []) for image in images
              for tag in image.get("RepoTags") or [] if tag != "<none>:<none>"][:MAX_CHECKS]
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda item: (item[0], check_one(docker, item[0], item[1], auth)), wanted))
    newer = sum(1 for _, result in results if result["status"] == "newer")
    docker.log(f"Docker image updates checked: {newer} of {len(results)} have newer images")
    return {"updates": dict(results)}


def build_cache(docker):
    """How much space Docker's build cache takes, and how much of it is in use."""
    found = docker.request("GET", "/system/df", timeout=120) or {}
    items = found.get("BuildCache") or []
    return {"buildCache": {"size": sum(item.get("Size") or 0 for item in items),
                           "inUse": sum(item.get("Size") or 0 for item in items if item.get("InUse")),
                           "items": len(items)}}
