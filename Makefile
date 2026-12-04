# WireGuard for Windows XP — host-side cross build (macOS, aarch64)
#   make          -> wgtun staticlib + wg.exe + wg-gui.exe (i686, XP-compatible)

CARGO   := cargo
TARGET  := i686-pc-windows-gnu
WGTUN_A := wgtun/target/$(TARGET)/release/libwgtun.a

CXX     := i686-w64-mingw32-g++
WINDRES := i686-w64-mingw32-windres
CFLAGS  := -Os -fno-exceptions -fno-rtti -fno-unwind-tables -fno-asynchronous-unwind-tables \
           -fno-stack-protector -mno-stack-arg-probe -static -nostdlib -Wall -Wextra -Isrc \
           $(ARCHFLAGS)
LDLIBS  := -lgcc -lkernel32 -luser32 -lgdi32 -ladvapi32 -lws2_32 -liphlpapi -lshell32 -lcomctl32

all: wg.exe wg-gui.exe

$(WGTUN_A): wgtun/src/lib.rs wgtun/Cargo.toml
	cd wgtun && $(CARGO) build --target $(TARGET) --release

src/wg.res: src/wg.rc src/wg.ico
	$(WINDRES) -I src -O coff -o $@ src/wg.rc

wg.exe: src/wg.cpp src/wgbase.h src/wgtun.h $(WGTUN_A) src/wg.res
	$(CXX) $(CFLAGS) -o $@ src/wg.cpp $(WGTUN_A) src/wg.res $(LDLIBS) -lsetupapi -lnewdev

wg-gui.exe: src/wg-gui.cpp src/wgbase.h src/wgtun.h src/wg.res
	$(CXX) $(CFLAGS) -mwindows -o $@ src/wg-gui.cpp src/wg.res $(LDLIBS)

wireguard-xp-setup.exe: wg.exe wg-gui.exe installer.nsi
	makensis installer.nsi

clean:
	rm -f wg.exe wg-gui.exe src/wg.res wireguard-xp-setup.exe
	cd wgtun && $(CARGO) clean --target $(TARGET)

.PHONY: all clean wireguard-xp-setup.exe
