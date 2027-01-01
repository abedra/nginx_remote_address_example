export PATH := $(shell pwd)/build/nginx/sbin:$(PATH)

default: compile

test:
	@test -f $(CURDIR)/vendor/test-nginx/lib/Test/Nginx/Util.pm || \
		{ echo "Pinned Test::Nginx not found in vendor/test-nginx. Run: make clean && make bootstrap" >&2; exit 1; }
	prove -I$(CURDIR)/vendor/test-nginx/lib t/*.t

compile:
	script/bootstrap compile

bootstrap:
	script/bootstrap

clean:
	script/bootstrap clean

start:
	build/nginx/sbin/nginx

stop:
	build/nginx/sbin/nginx -s stop

reload:
	build/nginx/sbin/nginx -s reload

.PHONY: clean start stop reload test