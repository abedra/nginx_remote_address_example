export PATH := $(shell pwd)/build/nginx/sbin:$(PATH)
export PERL5LIB := $(shell pwd)/vendor/test-nginx/lib:$(PERL5LIB)

default: compile

test:
	prove t/*.t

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