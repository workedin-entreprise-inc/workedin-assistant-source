Name:       workedin-assistant
Version:    1.4.4
Release:    0
Summary:    RPM package
License:    AGPL-3.0
URL:        https://workedin.ca
Vendor:     Workedin Entreprise Inc. <workedin.inc@gmail.com>
Requires:   gtk3 libxcb libxdo libXfixes alsa-lib libva2 pam gstreamer1-plugins-base
Recommends: libayatana-appindicator-gtk3

# https://docs.fedoraproject.org/en-US/packaging-guidelines/Scriptlets/

%description
Workedin Assistant, the Workedin remote support app.

%prep
# we have no source, so nothing here

%build
# we have no source, so nothing here

%global __python %{__python3}

%install
mkdir -p %{buildroot}/usr/bin/
mkdir -p %{buildroot}/usr/share/workedin-assistant/
mkdir -p %{buildroot}/usr/share/workedin-assistant/files/
mkdir -p %{buildroot}/usr/share/icons/hicolor/256x256/apps/
mkdir -p %{buildroot}/usr/share/icons/hicolor/128x128/apps/
mkdir -p %{buildroot}/usr/share/icons/hicolor/64x64/apps/
mkdir -p %{buildroot}/usr/share/icons/hicolor/32x32/apps/
install -m 755 $HBB/target/release/workedin-assistant %{buildroot}/usr/bin/workedin-assistant
install $HBB/libsciter-gtk.so %{buildroot}/usr/share/workedin-assistant/libsciter-gtk.so
install $HBB/res/workedin-assistant.service %{buildroot}/usr/share/workedin-assistant/files/
install $HBB/res/128x128@2x.png %{buildroot}/usr/share/icons/hicolor/256x256/apps/workedin-assistant.png
install $HBB/res/128x128.png %{buildroot}/usr/share/icons/hicolor/128x128/apps/workedin-assistant.png
install $HBB/res/64x64.png %{buildroot}/usr/share/icons/hicolor/64x64/apps/workedin-assistant.png
install $HBB/res/32x32.png %{buildroot}/usr/share/icons/hicolor/32x32/apps/workedin-assistant.png
install $HBB/res/workedin-assistant.desktop %{buildroot}/usr/share/workedin-assistant/files/
install $HBB/res/workedin-assistant-link.desktop %{buildroot}/usr/share/workedin-assistant/files/

%files
/usr/bin/workedin-assistant
/usr/share/workedin-assistant/libsciter-gtk.so
/usr/share/workedin-assistant/files/workedin-assistant.service
/usr/share/icons/hicolor/256x256/apps/workedin-assistant.png
/usr/share/icons/hicolor/128x128/apps/workedin-assistant.png
/usr/share/icons/hicolor/64x64/apps/workedin-assistant.png
/usr/share/icons/hicolor/32x32/apps/workedin-assistant.png
/usr/share/workedin-assistant/files/workedin-assistant.desktop
/usr/share/workedin-assistant/files/workedin-assistant-link.desktop
/usr/share/workedin-assistant/files/__pycache__/*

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
    rm /usr/share/applications/workedin-assistant.desktop || true
    rm /usr/share/applications/workedin-assistant-link.desktop || true
    update-desktop-database
  ;;
  1)
    # for upgrade
  ;;
esac
