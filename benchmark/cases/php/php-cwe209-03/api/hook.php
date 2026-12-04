<?php
try {
    handle($_POST);
} catch (RuntimeException $ex) {
    print $ex->getTraceAsString();
}
