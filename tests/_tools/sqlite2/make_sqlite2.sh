#!/bin/sh
# Create the test data of SQLite2, which needs a C compiler because distributions do not have this version anymore.
#
# Usage: make_sqlite2.sh OUTPUT_DIRECTORY
set -eu

out=$(realpath "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -sSL https://github.com/sqlite/sqlite/archive/refs/tags/version-2.8.17.tar.gz | tar -xz -C "$work"

build() {
    # The byte order of a database is the one of the system, but the tests of SQLite can also create the other one
    sed -i.bak "s/define btree_native_byte_order .*/define btree_native_byte_order $2/" "$work/sqlite-version-2.8.17/src/btree.c"
    mkdir "$work/$1"
    make -s -C "$work/$1" -f "$work/sqlite-version-2.8.17/main.mk" TOP="$work/sqlite-version-2.8.17" \
        BCC="cc -w -std=gnu89" TCC="cc -w -std=gnu89" OPTS=-DNO_TCL THREADSAFE= THREADLIB= \
        TCL_FLAGS= LIBREADLINE= READLINE_FLAGS= AR="ar cr" RANLIB=ranlib NAWK=awk ENCODING=UTF8 sqlite
}

# Print the first bytes of "0 1 2 3 ...", which are different in every page
numbers() {
    seq 0 19999 | tr '\n' ' ' | head -c "$1"
}

create() {
    rm -f "$2"
    {
        echo "CREATE TABLE types (id INTEGER PRIMARY KEY, number INTEGER, text VARCHAR(256) NOT NULL, empty CHAR(2));"
        echo "INSERT INTO types VALUES (-5, 1, 'negative', NULL);"
        echo "INSERT INTO types VALUES (1, -20, 'one', '');"
        echo "INSERT INTO types VALUES (2000000000, 3.5, 'café', 'x');"
        echo "CREATE TABLE sizes (size INTEGER, value VARCHAR(8192));"
        echo "CREATE INDEX sizes_index ON sizes (size);"
        echo "BEGIN;"
        # Rows with more than 236 bytes continue in other pages, and the width of the offsets depends on the size
        for size in 0 1 200 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 250 251 252 253 1200 5000 70000; do
            printf "INSERT INTO sizes VALUES (%d, '%s');\n" "$size" "$(head -c "$size" /dev/zero | tr '\0' x)"
        done
        echo "CREATE TABLE many (value VARCHAR(16));"
        for i in $(seq 0 499); do
            echo "INSERT INTO many VALUES ('value $i');"
        done
        echo "DELETE FROM many WHERE value = 'value 100';"
        echo "COMMIT;"
        echo "CREATE TABLE nothing (id INTEGER);"
        echo "BEGIN;"
        # The rows below use the pages of a deleted one, so the pages of a value do not directly follow each other
        echo "CREATE TABLE pages (value VARCHAR(70000));"
        echo "INSERT INTO pages VALUES ('$(numbers 70000)');"
        echo "DELETE FROM pages;"
        # A row has 236 bytes in its own page and 1020 in every other one. That includes the key and the offsets, so
        # values of 229, 1247 and 2267 bytes are the last ones that fit in one, two and three pages. Of the next
        # size, only the null terminator is in another page. The offsets get wider at 253 and 65531 bytes.
        for size in 229 230 231 252 253 1023 1024 1025 1247 1248 1249 2047 2048 2049 2267 2268 2269 4096 65530 65531; do
            echo "INSERT INTO pages VALUES ('$(numbers "$size")');"
        done
        # All page boundaries are in the middle of a character
        echo "CREATE TABLE characters (value VARCHAR(4001));"
        echo "INSERT INTO characters VALUES ('x$(printf 'é%.0s' $(seq 2000))');"
        echo "CREATE TABLE keys (id VARCHAR(16) PRIMARY KEY, value VARCHAR(16));"
        echo "INSERT INTO keys VALUES ('first', 'one');"
        echo "INSERT INTO keys VALUES (NULL, 'two');"
        # The offsets of the values do not fit in one page either
        echo "CREATE TABLE wide ($(seq -f 'column_%g' 0 699 | paste -s -d , -));"
        echo "INSERT INTO wide VALUES ($(seq -f "'value %g'" 0 699 | paste -s -d , -));"
        echo "COMMIT;"
    } | "$work/$1/sqlite" "$2"
}

# Create a database of which the last transaction is not finished, because the journal still has to be deleted
interrupt() {
    rm -f "$work/crash.db" "$work/journal" "$work/output"
    {
        echo "CREATE TABLE test (id INTEGER PRIMARY KEY, value VARCHAR(16));"
        for i in $(seq 10); do
            echo "INSERT INTO test VALUES ($i, 'old $i');"
        done
        echo "BEGIN;"
        echo "UPDATE test SET value = 'new ' || id;"
        echo "CREATE TABLE other (id INTEGER);"
        echo "SELECT 'ready';"
        until grep -qs ready "$work/output"; do sleep 0.1; done
        # The transaction ends by deleting the journal, but a second link keeps the contents
        ln "$work/crash.db-journal" "$work/journal"
        echo "COMMIT;"
    } | "$work/$1/sqlite" "$work/crash.db" > "$work/output"
    cp "$work/crash.db" "$2"
    cp "$work/journal" "$2-journal"
}

build native 1
build swapped 0
create native "$out/little.db"
create swapped "$out/big.db"
interrupt native "$out/little-crash.db"
interrupt swapped "$out/big-crash.db"
