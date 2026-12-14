image := kozane-dev
container := kozane-dev
repo := $(abspath ..)
# Hard cap (swap included) so a runaway cbmc is OOM-killed inside the
# container instead of thrashing the host; one Kani proof peaks near 28 GB.
# 64g still froze the host (121 GB, ~38 GB held by other services) in M3b.
memory ?= 40g

.PHONY: build
build:
	docker build \
		--build-arg UID=$(shell id -u) \
		--build-arg GID=$(shell id -g) \
		-t $(image) .

# The same image for an x86_64 host (post-M6 plan P5). Built natively there;
# under emulation on an arm64 host it takes hours.
.PHONY: build-amd64
build-amd64:
	docker build --platform linux/amd64 \
		--build-arg UID=$(shell id -u) \
		--build-arg GID=$(shell id -g) \
		-t $(image):amd64 .

# M9 plan D8: KVM where the host has it (gx10), with the device's group so
# the unprivileged dev user can open it; QEMU's mem-lock needs the memlock
# limit lifted (P14).
kvm_flags := $(if $(wildcard /dev/kvm),--device /dev/kvm --group-add $(shell stat -c %g /dev/kvm))

.PHONY: run
run: build
	# No NET_ADMIN: integration tests create an unprivileged user + network
	# namespace (allowed by seccomp-userns.json) and run QEMU and wireguard-go
	# inside it; /dev/net/tun alone grants nothing in the container's own netns.
	# --init: `sleep inf` as PID 1 reaps no orphan, and four days of self-test
	# zombies filled the container's pids limit until nothing could fork (M11).
	docker run -d --init --name $(container) \
		--security-opt seccomp=$(abspath seccomp-userns.json) \
		--device /dev/net/tun \
		$(kvm_flags) \
		--ulimit memlock=-1 \
		--memory $(memory) --memory-swap $(memory) \
		--mount type=bind,src=$(repo),dst=/work \
		--mount type=volume,src=kozane-cargo-registry,dst=/home/dev/.cargo/registry \
		$(image) sleep inf

# M11 plan D18, after the signed-tag check (docs/operations/deploy.md):
# nothing from before it is reused. The cargo registry volume and the
# tools' build volume (tools/keyhost-docker's) are new and named after the
# tag object (oid=<its id>), so an existing one refuses
# (S65); an earlier tag's container goes; the selected buildx builder is
# named once and every step below goes to it by --builder, through buildx
# itself, so DOCKER_BUILDKIT=0 cannot send one to the legacy builder; its
# build cache is pruned, and a record the prune leaves (one a running
# build holds) refuses; --load puts the image in the local store whatever
# the builder's driver; the image is named by its ID, which is what the last
# line hands to tools/keyhost-docker. Its tag is the oid, never one a
# later build moves. A failed build is run again, up to `tries` in all,
# each try going on from the layers the earlier ones made. The recipe's
# fetches have no retry of their own (the Dockerfile is frozen, M11 plan
# F73), and a network that drops some connections fails nearly every
# whole build (D18 at v0.4.0-rc.1). A build another client starts on the
# same builder after the check can add to the cache: D18 runs with no
# other build on this docker (RM11-10).
tries := 10

.PHONY: verified
verified:
	@printf '%s\n' '$(oid)' | grep -Eqx '[0-9a-f]{40}' \
		|| { echo "docker: verified needs oid=<the verified tag object's id>" >&2; exit 2; }
	@volumes=$$(docker volume ls -q) || exit 1; \
	if printf '%s\n' "$$volumes" | grep -Eqx 'kozane-(cargo|tools)-$(oid)'; then \
		echo "docker: the volume kozane-cargo-$(oid) or kozane-tools-$(oid) already exists; D18 reuses none" \
			"(S65). An earlier check of this tag ended here: docker image inspect --format '{{.Id}}'" \
			"$(image):$(oid) prints its KOZANE_IMAGE. To check it again, docker volume rm" \
			"kozane-cargo-$(oid) kozane-tools-$(oid) first" >&2; exit 1; fi
	docker rm -f $(container)
	@b=$$(docker buildx inspect | sed -n '1s/^Name: *//p'); [ -n "$$b" ] \
		|| { echo "docker: buildx names no selected builder; D18 builds nothing" >&2; exit 1; }; \
	docker buildx prune --builder "$$b" -af > /dev/null || exit 1; \
	left=$$(docker buildx du --builder "$$b" --format '{{.ID}}') || exit 1; [ -z "$$left" ] \
		|| { echo "docker: the build cache holds records the prune left, a running build's; D18 reuses none:" \
			"run it with no other build on this docker (RM11-10)" >&2; exit 1; }; \
	iid=$$(mktemp) && trap 'rm -f "$$iid"' EXIT && n=1 \
	&& until docker buildx build --builder "$$b" --load --iidfile "$$iid" \
		--build-arg UID=$(shell id -u) \
		--build-arg GID=$(shell id -g) \
		-t $(image):$(oid) .; do \
		[ $$n -lt $(tries) ] || { echo "docker: the image build failed $(tries) times; no volume made" >&2; exit 1; }; \
		n=$$((n + 1)); echo "docker: the image build failed; try $$n of $(tries) goes on from this run's layers" >&2; \
	done \
	&& docker volume create kozane-cargo-$(oid) > /dev/null \
	&& docker volume create kozane-tools-$(oid) > /dev/null \
	&& echo "KOZANE_IMAGE=$$(cat "$$iid") KOZANE_TAG_OID=$(oid)"

.PHONY: exec
exec:
	docker exec -it $(container) bash

.PHONY: rm
rm:
	docker rm -f $(container)
