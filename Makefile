TARGET = fscrypt_v1
CFLAGS += -Wall -O2

all: ${TARGET}

clean:
	rm -rf ${TARGET}
.phony: clean
