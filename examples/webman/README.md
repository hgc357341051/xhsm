# webman

Copy `XhsmCrypto.php` + `config_xhsm.php`.  
**Not** published as `xhsm/webman` on Packagist.

Process note: workerman workers stay up — never introduce extension-global mutable crypto state; 0.2 removed `Signature::register` for this reason.
