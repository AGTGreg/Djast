.PHONY: dev clean

# Generate a test instance with default values in /tmp/djast-dev/MyProject.
# --vcs-ref=HEAD builds from the checked-out branch, uncommitted changes
# included. Without it Copier builds from the latest release tag.
dev:
	rm -rf /tmp/djast-dev
	copier copy --vcs-ref=HEAD . /tmp/djast-dev/MyProject --defaults --trust
	@echo ""
	@echo "Test instance created at /tmp/djast-dev/MyProject"
	@echo "  cd /tmp/djast-dev/MyProject && docker compose up --build"

clean:
	rm -rf /tmp/djast-dev
