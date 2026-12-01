.PHONY: dev clean

# Generate a test instance with default values.
# --vcs-ref=HEAD builds from the checked-out branch, uncommitted changes
# included. Without it Copier builds from the latest release tag.
dev:
	rm -rf /tmp/djast-dev
	copier copy --vcs-ref=HEAD . /tmp/djast-dev --defaults --trust
	@echo ""
	@echo "Test instance created at /tmp/djast-dev"
	@echo "  cd /tmp/djast-dev/MyProject && docker compose up --build"

clean:
	rm -rf /tmp/djast-dev
