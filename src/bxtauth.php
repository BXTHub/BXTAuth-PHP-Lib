<?php

namespace BXTAuth;

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

class api
{
    public $name;
    public $ownerid;

    public function __construct($name, $ownerid)
    {
        $this->name = $name;
        $this->ownerid = $ownerid;
    }

    public function init()
    {
        if (empty($this->name) || strlen($this->ownerid) != 10) {
            die("Go to <a href=\"https://bxthub.com/bxt-auth/app/\" target=\"blank\">https://bxthub.com/bxt-auth/app/</a> and click the <b>PHP</b> button in the App credentials code. Copy that & paste in <code style=\"background-color: #eee;border-radius: 3px;font-family: courier, monospace;padding: 0 3px;\">credentials.php</code>");
        }

        $data = array(
            "type" => "init",
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $response = $this->req($data);

        if ($response == "BXTAuth_Invalid") {
            die("Go to <a href=\"https://bxthub.com/bxt-auth/app/\" target=\"blank\">https://bxthub.com/bxt-auth/app/</a> and click the <b>PHP</b> button in the App credentials code. Copy that & paste in <code style=\"background-color: #eee;border-radius: 3px;font-family: courier, monospace;padding: 0 3px;\">credentials.php</code>");
        }

        $json = json_decode($response);

        if (!$json->success) {
            die($json->message);
        } else {
            $_SESSION['sessionid'] = $json->sessionid;
        }
    }

    // Retrieve real hardware ID on local machine (Windows SID / Linux machine-id)
    public function getHwid()
    {
        static $cachedHwid = null;
        if ($cachedHwid !== null) {
            return $cachedHwid;
        }
        if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN') {
            $out = @shell_exec("wmic useraccount where name='%username%' get sid /value 2>nul");
            if ($out && preg_match('/SID=([^\r\n\s]+)/i', $out, $m)) {
                return $cachedHwid = trim($m[1]);
            }
            $ps = @shell_exec('powershell -NoProfile -Command "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value" 2>nul');
            if ($ps && trim($ps) !== '') {
                return $cachedHwid = trim($ps);
            }
        } elseif (is_readable('/etc/machine-id')) {
            $id = trim((string)@file_get_contents('/etc/machine-id'));
            if ($id !== '') {
                return $cachedHwid = $id;
            }
        }
        return $cachedHwid = strtoupper(hash('sha256', php_uname('n') . '|' . php_uname('m') . '|' . get_current_user()));
    }

    // Authentication Functions
    public function login($username, $password, $code = null, $hwid = null)
    {
        $resolvedHwid = ($hwid !== null && $hwid !== '') ? $hwid : $this->getHwid();
        $data = array(
            "type" => "login",
            "username" => $username,
            "pass" => $password,
            "hwid" => $resolvedHwid,
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        if (!is_null($code)) $data["code"] = $code;

        $response = $this->req($data);
        $json = json_decode($response);

        if (!$json->success) {
            unset($_SESSION['sessionid']);
            $this->error($json->message);
        } else {
            $_SESSION["user_data"] = (array)$json->info;
        }

        return $json->success;
    }

    public function loginEmail($email, $password, $code = null, $hwid = null)
    {
        $resolvedHwid = ($hwid !== null && $hwid !== '') ? $hwid : $this->getHwid();
        $data = array(
            "type" => "loginEmail",
            "email" => $email,
            "pass" => $password,
            "hwid" => $resolvedHwid,
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        if (!is_null($code)) $data["code"] = $code;

        $response = $this->req($data);
        $json = json_decode($response);

        if (!$json->success) {
            unset($_SESSION['sessionid']);
            $this->error($json->message);
        } else {
            $_SESSION["user_data"] = (array)$json->info;
        }

        return $json->success;
    }

    public function register($username, $password, $key, $hwid = null)
    {
        $resolvedHwid = ($hwid !== null && $hwid !== '') ? $hwid : $this->getHwid();
        $data = array(
            "type" => "register",
            "username" => $username,
            "pass" => $password,
            "key" => $key,
            "hwid" => $resolvedHwid,
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $response = $this->req($data);
        $json = json_decode($response);

        if (!$json->success) {
            unset($_SESSION['sessionid']);
            $this->error($json->message);
        } else {
            $_SESSION["user_data"] = (array)$json->info;
        }

        return $json->success;
    }

    public function license($key, $code = null, $hwid = null)
    {
        $resolvedHwid = ($hwid !== null && $hwid !== '') ? $hwid : $this->getHwid();
        $data = array(
            "type" => "license",
            "key" => $key,
            "hwid" => $resolvedHwid,
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        if (!is_null($code)) $data["code"] = $code;

        $response = $this->req($data);
        $json = json_decode($response);

        if (!$json->success) {
            unset($_SESSION['sessionid']);
            $this->error($json->message);
        } else {
            $_SESSION["user_data"] = (array)$json->info;
        }

        return $json->success;
    }

    public function upgrade($username, $key)
    {
        $data = array(
            "type" => "upgrade",
            "username" => $username,
            "key" => $key,
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $response = $this->req($data);
        $json = json_decode($response);

        if (!$json->success) {
            unset($_SESSION['sessionid']);
            $this->error($json->message);
        }

        return $json->success;
    }

    public function forgot($username, $email)
    {
        $data = array(
            "type" => "forgot", 
            "username" => $username,
            "email" => $email, 
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $response = $this->req($data);
        $json = json_decode($response);

        if (!$json->success) {
            $this->error($json->message);
        }

        return $json->success;
    }

    // Account Actions
    public function logout()
    {
        $data = array(
            "type" => "logout",
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $this->req($data);
    }

    public function enable2fa($code = null)
    {
        $data = array(
            "type" => "2faenable",
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid,
            "code" => $code
        );

        $response = $this->req($data);
        $json = json_decode($response);

        if (isset($json->sessionid)) $_SESSION['sessionid'] = $json->sessionid;

        if ($json->success) {
            if (empty($code)) {
                if (isset($json->{'2fa'}->secret_code)) {
                    $secretCode = trim($json->{'2fa'}->secret_code);
                    echo "<script>
                        if (navigator.clipboard) {
                            navigator.clipboard.writeText('" . addslashes($secretCode) . "')
                                .then(() => alert('Your 2FA Secret Code copied to clipboard: " . addslashes($secretCode) . "'))
                                .catch(() => alert('Your 2FA Secret Code: " . addslashes($secretCode) . "'));
                        } else {
                            alert('Your 2FA Secret Code: " . addslashes($secretCode) . "');
                        }
                    </script>";
                }
            } else {
                echo "<script>alert('2FA successfully enabled!');</script>";
            }
        } else {
            $this->error($json->message);
        }
    }

    public function disable2fa($code)
    {
        $data = array(
            "type" => "2fadisable",
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid,
            "code" => $code
        );

        $response = $this->req($data);
        $json = json_decode($response);

        if ($json->success) {
            echo "<script>alert('2FA successfully disabled!');</script>";
        } else {
            $this->error($json->message);
        }
    }

    public function ban($reason)
    {
        $data = array(
            "type" => "ban",
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid,
            "reason" => $reason
        );

        $response = $this->req($data);
        $json = json_decode($response);

        if (!$json->success) $this->error($json->message);

        return $json->success;
    }

    // Variable Functions
    public function var($varid)
    {
        $data = array(
            "type" => "var",
            "varid" => $varid,
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $response = $this->req($data);
        $json = json_decode($response);

        if (!$json->success) {
            unset($_SESSION['sessionid']);
            $this->error($json->message);
        } else {
            return $json->message;
        }
    }

    public function setvar($varname, $data)
    {
        $data = array(
            "type" => "setvar",
            "var" => $varname,
            "data" => $data,
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $this->req($data);
    }

    public function getvar($varid)
    {
        $data = array(
            "type" => "getvar",
            "var" => $varid,
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $response = $this->req($data);
        $json = json_decode($response);

        return $json->success ? $json->response : null;
    }

    // Misc Functions
    public function log($message)
    {
        $data = array(
            "type" => "log",
            "pcuser" => gethostname(),
            "message" => $message,
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $this->req($data);
    }

    public function webhook($webid, $param, $body = "", $conttype = "")
    {
        $data = array(
            "type" => "webhook",
            "webid" => $webid,
            "params" => $param,
            "body" => $body,
            "conttype" => $conttype,
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $response = $this->req($data);
        $json = json_decode($response);

        return $json->success ? $json->response : null;
    }

    public function fetchOnline()
    {
        $data = array(
            "type" => "fetchOnline",
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $response = $this->req($data);
        $json = json_decode($response);

        return $json->success ? $json->response : null;
    }

    public function checkBlack()
    {
        $data = array(
            "type" => "checkBlack",
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $response = $this->req($data);
        $json = json_decode($response);

        return $json->success ? $json->response : null;
    }

    public function chatGet($channel)
    {
        $data = array(
            "type" => "chatget",
            "channel" => $channel,
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $response = $this->req($data);
        $json = json_decode($response);

        return $json->success ? $json->messages : null;
    }

    public function chatSend($message, $channel)
    {
        $data = array(
            "type" => "chatsend",
            "message" => $message,
            "channel" => $channel,
            "sessionid" => $_SESSION['sessionid'],
            "name" => $this->name,
            "ownerid" => $this->ownerid
        );

        $response = $this->req($data);
        $json = json_decode($response);

        return $json->success ? $json->message : null;
    }

    // Core Helpers
    private static $cloudflareResolvedIp = null;

    private function resolveHostViaCloudflare(string $host): ?string
    {
        if (self::$cloudflareResolvedIp !== null) {
            return self::$cloudflareResolvedIp ?: null;
        }
        foreach (['1.1.1.1', '1.0.0.1'] as $dnsIp) {
            $ch = curl_init("https://{$dnsIp}/dns-query?name=" . rawurlencode($host) . "&type=A");
            if (!$ch) {
                continue;
            }
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => 5,
                CURLOPT_CONNECTTIMEOUT => 3,
                CURLOPT_HTTPHEADER => ['Accept: application/dns-json'],
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
            ]);
            $res = curl_exec($ch);
            curl_close($ch);
            if (is_string($res) && $res !== '') {
                $decoded = json_decode($res, true);
                if (!empty($decoded['Answer']) && is_array($decoded['Answer'])) {
                    foreach ($decoded['Answer'] as $ans) {
                        if (($ans['type'] ?? 0) === 1 && !empty($ans['data']) && filter_var($ans['data'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                            $ips[] = (string)$ans['data'];
                        }
                    }
                    if (!empty($ips)) {
                        self::$cloudflareResolvedIp = implode(',', array_unique($ips));
                        return self::$cloudflareResolvedIp;
                    }
                }
            }
        }
        self::$cloudflareResolvedIp = '';
        return null;
    }

    private function req($data)
    {
        $url = "https://bxthub.com/bxt-auth/api/1.2/";
        $host = parse_url($url, PHP_URL_HOST) ?: 'bxthub.com';
        $cfIpsRaw = $this->resolveHostViaCloudflare($host);
        $targets = $cfIpsRaw ? explode(',', $cfIpsRaw) : [];
        $targets[] = '';

        $response = false;
        $http_code = 0;
        $header_size = 0;
        $lastErr = '';

        foreach ($targets as $cfIp) {
            $curl = curl_init($url);
            curl_setopt($curl, CURLOPT_USERAGENT, "BXTAuth");
            curl_setopt($curl, CURLOPT_RETURNTRANSFER, true);
            curl_setopt($curl, CURLOPT_HEADER, true);
            curl_setopt($curl, CURLOPT_CONNECTTIMEOUT, 6);
            curl_setopt($curl, CURLOPT_TIMEOUT, 15);
            curl_setopt($curl, CURLOPT_POST, 1);
            curl_setopt($curl, CURLOPT_SSL_VERIFYHOST, 2);
            curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, true);
            if (defined('CURLOPT_DNS_SERVERS')) {
                @curl_setopt($curl, CURLOPT_DNS_SERVERS, '1.1.1.1,1.0.0.1');
            }
            if ($cfIp !== '') {
                curl_setopt($curl, CURLOPT_RESOLVE, ["{$host}:443:{$cfIp}"]);
            }
            curl_setopt($curl, CURLOPT_POSTFIELDS, $data);

            $response = curl_exec($curl);
            if ($response !== false) {
                $http_code = curl_getinfo($curl, CURLINFO_HTTP_CODE);
                $header_size = curl_getinfo($curl, CURLINFO_HEADER_SIZE);
                curl_close($curl);
                if ($cfIp !== '') {
                    self::$cloudflareResolvedIp = $cfIp;
                }
                break;
            }
            $lastErr = curl_error($curl);
            curl_close($curl);
        }

        if ($response === false) {
            die("BXTAuth connection error: " . htmlspecialchars($lastErr, ENT_QUOTES, 'UTF-8'));
        }

        if ($http_code == 429) {
            die("You're connecting too fast to loader, slow down");
        }

        $header_str = substr($response, 0, $header_size);
        $body = substr($response, $header_size);

        $headers = array();
        foreach (explode("\r\n", $header_str) as $line) {
            $parts = explode(': ', $line, 2);
            if (isset($parts[1])) {
                $headers[strtolower(trim($parts[0]))] = trim($parts[1]);
            }
        }

        $this->sigCheck($body, $headers, $data['type'] ?? '');

        $json = json_decode($body);
        if ($json && isset($json->ownerid) && $json->ownerid != $this->ownerid) {
            die("Application mismatch. Terminating process.");
        }

        return $body;
    }

    private function sigCheck(string $resp, array $headers, string $type): void
    {
        $skipTypes = ['log', 'file', '2faenable', '2fadisable'];
        if (in_array($type, $skipTypes, true) || $resp === 'BXTAuth_Invalid') {
            return;
        }
        // Optional BXT Auth API 1.2 HMAC verification when app secret is set on this instance
        if (!empty($this->secret) && !empty($headers['x-bxt-signature']) && !empty($headers['x-bxt-timestamp'])) {
            $ts = $headers['x-bxt-timestamp'];
            if (!ctype_digit($ts) || abs(time() - (int)$ts) > 300) {
                $this->failSignatureCheck();
            }
            $expected = hash_hmac('sha256', $ts . '.' . $resp, (string)$this->secret);
            if (!hash_equals($expected, $headers['x-bxt-signature'])) {
                $this->failSignatureCheck();
            }
        }
    }

    private function failSignatureCheck(): void
    {
        http_response_code(401);
        exit('Signature verification failed.');
    }

    public function error($msg)
    {
        echo "<script>
            const notyf = new Notyf();
            notyf.error({
                message: '" . addslashes($msg) . "',
                duration: 3500,
                dismissible: true
            });
        </script>";
    }

    public function success($msg)
    {
        echo "<script>
            const notyf = new Notyf();
            notyf.success({
                message: '" . addslashes($msg) . "',
                duration: 3500,
                dismissible: true
            });
        </script>";
    }
}
