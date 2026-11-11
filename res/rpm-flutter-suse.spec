Name:       workedin-assistant
Version:    1.4.4
Release:    0
Summary:    RPM package
License:    AGPL-3.0
URL:        https://workedin.ca
Vendor:     Workedin Entreprise Inc. <workedin.inc@gmail.com>
Requires:   gtk3 libxcb1 xdotool libXfixes3 alsa-utils libXtst6 libva2 pam gstreamer-plugins-base gstreamer-plugin-pipewire
Recommends: libayatana-appindicator3-1
Provides:   libdesktop_drop_plugin.so()(64bit), libdesktop_multi_window_plugin.so()(64bit), libfile_selector_linux_plugin.so()(64bit), libflutter_custom_cursor_plugin.so()(64bit), libflutter_linux_gtk.so()(64bit), libscreen_retriever_plugin.so()(64bit), libtray_manager_plugin.so()(64bit), liburl_launcher_linux_plugin.so()(64bit), libwindow_manager_plugin.so()(64bit), libwindow_size_plugin.so()(64bit), libtexture_rgba_renderer_plugin.so()(64bit)

# https://docs.fedoraproject.org/en-US/packaging-guidelines/Scriptlets/

%description
Workedin Assistant, the Workedin remote support app.

%prep
# we have no source, so nothing here

%build
# we have no source, so nothing here

# %global __python %{__python3}

%install

mkdir -p "%{buildroot}/usr/share/workedin-assistant" && cp -r ${HBB}/flutter/build/linux/x64/release/bundle/* -t "%{buildroot}/usr/share/workedin-assistant"
mkdir -p "%{buildroot}/usr/bin"
install -Dm 644 $HBB/res/workedin-assistant.service -t "%{buildroot}/usr/share/workedin-assistant/files"
install -Dm 644 $HBB/res/workedin-assistant.desktop -t "%{buildroot}/usr/share/workedin-assistant/files"
install -Dm 644 $HBB/res/workedin-assistant-link.desktop -t "%{buildroot}/usr/share/workedin-assistant/files"
install -Dm 644 $HBB/res/128x128@2x.png "%{buildroot}/usr/share/icons/hicolor/256x256/apps/workedin-assistant.png"
install -Dm 644 $HBB/res/128x128.png "%{buildroot}/usr/share/icons/hicolor/128x128/apps/workedin-assistant.png"
install -Dm 644 $HBB/res/64x64.png "%{buildroot}/usr/share/icons/hicolor/64x64/apps/workedin-assistant.png"
install -Dm 644 $HBB/res/32x32.png "%{buildroot}/usr/share/icons/hicolor/32x32/apps/workedin-assistant.png"

%files
/usr/share/workedin-assistant/*
/usr/share/workedin-assistant/files/workedin-assistant.service
/usr/share/icons/hicolor/256x256/apps/workedin-assistant.png
/usr/share/icons/hicolor/128x128/apps/workedin-assistant.png
/usr/share/icons/hicolor/64x64/apps/workedin-assistant.png
/usr/share/icons/hicolor/32x32/apps/workedin-assistant.png
/usr/share/workedin-assistant/files/workedin-assistant.desktop
/usr/share/workedin-assistant/files/workedin-assistant-link.desktop

%changelog
# let's skip this for now

%pre
# can do something for centos7
case "$1" in
  1)
    # for install
  ;;
  2)
    # for upgrade
    systemctl stop workedin-assistant || true
  ;;
esac

%post
cp /usr/share/workedin-assistant/files/workedin-assistant.service /etc/systemd/system/workedin-assistant.service
cp /usr/share/workedin-assistant/files/workedin-assistant.desktop /usr/share/applications/
cp /usr/share/workedin-assistant/files/workedin-assistant-link.desktop /usr/share/applications/
ln -sf /usr/share/workedin-assistant/workedin-assistant /usr/bin/workedin-assistant
systemctl daemon-reload
systemctl enable workedin-assistant
systemctl start workedin-assistant
update-desktop-database

%preun
case "$1" in
  0)
    # for uninstall
    systemctl stop workedin-assistant || true
    systemctl disable workedin-assistant || true
    rm /etc/systemd/system/workedin-assistant.service || true
  ;;
  1)
    # for upgrade
  ;;
esac

%postun
case "$1" in
  0)
    # for uninstall
    rm /usr/bin/workedin-assistant || true
    rmdir /usr/lib/workedin-assistant || true
    rmdir /usr/local/workedin-assistant || true
    rmdir /usr/share/workedin-assistant || true
    rm /usr/share/applications/workedin-assistant.desktop || true
    rm /usr/share/applications/workedin-assistant-link.desktop || true
    update-desktop-database
  ;;
  1)
    # for upgrade
    rmdir /usr/lib/workedin-assistant || true
    rmdir /usr/local/workedin-assistant || true
  ;;
esac
