<?php
// What PHP's rfc1867 parser made of the request: every $_POST value
// (flattened, names are mangled by PHP anyway) and every uploaded file name.
header('Content-Type: application/json');
$vals = [];
array_walk_recursive($_POST, function ($v) use (&$vals) { $vals[] = (string)$v; });
$files = [];
foreach ($_FILES as $f) {
    $n = $f['name'];
    if (is_array($n)) {
        array_walk_recursive($n, function ($v) use (&$files) { $files[] = (string)$v; });
    } else {
        $files[] = (string)$n;
    }
}
echo json_encode(['php' => PHP_VERSION, 'post' => $vals, 'files' => $files]);
