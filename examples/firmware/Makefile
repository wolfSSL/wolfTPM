CC=gcc
CFLAGS=-Wall -Werror -Wextra -g
LIBS=

all: clean ifx_fw_extract

ifx_fw_extract: ifx_fw_extract.o
	$(CC) -o $@ $^ $(CFLAGS) $(LIBS)

check: ifx_fw_extract
	python3 ifx_fw_extract_test.py ./ifx_fw_extract

.PHONY: clean check

clean:
	rm -f *.o ifx_fw_extract
