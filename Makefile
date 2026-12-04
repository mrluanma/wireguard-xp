# WireGuard for Windows XP — host-side cross build (macOS, aarch64)
#   make          -> wgtun staticlib + wg.exe + wg-gui.exe (i686, XP-compatible)

CARGO   := cargo
TARGET  := i686-pc-windows-gnu
WGTUN_A := wgtun/target/$(TARGET)/release/libwgtun.a

CXX     := i686-w64-mingw32-g++
CFLAGS  := -Os -fno-exceptions -fno-rtti -fno-unwind-tables -fno-asynchronous-unwind-tables \
           -fno-stack-protector -mno-stack-arg-probe -static -nostdlib -Wall -Wextra -Isrc \
           $(ARCHFLAGS)
LDLIBS  := -lgcc -lkernel32 -luser32 -lgdi32 -ladvapi32 -lws2_32 -liphlpapi -lshell32 -lcomctl32

all: wg.exe wg-gui.exe

$(WGTUN_A): wgtun/src/lib.rs wgtun/Cargo.toml
	cd wgtun && $(CARGO) build --target $(TARGET) --release

wg.exe: src/wg.cpp src/wgbase.h src/wgtun.h $(WGTUN_A)
	$(CXX) $(CFLAGS) -o $@ src/wg.cpp $(WGTUN_A) $(LDLIBS)

wg-gui.exe: src/wg-gui.cpp src/wgbase.h src/wgtun.h
	$(CXX) $(CFLAGS) -mwindows -o $@ src/wg-gui.cpp $(LDLIBS)

clean:
	rm -f wg.exe wg-gui.exe
	cd wgtun && $(CARGO) clean --target $(TARGET)

.PHONY: all clean
