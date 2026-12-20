<?php
/**
 * All-in-One PHP PDF Digital Signer (Streamlined)
 * ------------------------------------------------------------
 * Lightweight single-file PHP utility to cryptographically sign
 * PDF documents (PDF 1.0 - 1.7) using PKCS#7 detached signatures
 * (adbe.pkcs7.detached) via pure PHP + OpenSSL.
 *
 * Requirements:
 *   - PHP 7.4+ (PHP 8.x recommended)
 *   - OpenSSL extension enabled
 *   - zlib extension enabled (for PDF 1.5+ FlateDecode streams)
 */

declare(strict_types=1);

date_default_timezone_set('Asia/Dhaka');

session_start();

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');
header('Referrer-Policy: same-origin');

const MAX_UPLOAD_BYTES  = 20 * 1024 * 1024; // 20 MB
const SIG_RESERVE_BYTES = 16384;            // 16 KB reserved for DER PKCS#7 blob

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrfToken = $_SESSION['csrf_token'];

function h(string $str): string
{
    return htmlspecialchars($str, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function detectHostAndDomain(): array
{
    $rawHost = $_SERVER['HTTP_HOST'] ?? ($_SERVER['SERVER_NAME'] ?? 'localhost');
    $host = strtolower(trim(explode(':', $rawHost)[0]));
    $host = preg_replace('/[^a-z0-9.\-]/', '', $host) ?: 'localhost';
    $clean = preg_replace('/^www\./i', '', $host) ?: $host;

    if (filter_var($clean, FILTER_VALIDATE_IP) || strpos($clean, '.') === false) {
        return ['host' => $host, 'domain' => $clean, 'email' => 'info@' . $clean];
    }

    $parts = explode('.', $clean);
    $count = count($parts);
    $multiTlds = [
        'com.bd', 'org.bd', 'net.bd', 'edu.bd', 'gov.bd', 'ac.bd',
        'co.uk', 'org.uk', 'ac.uk', 'com.au', 'net.au', 'org.au',
    ];
    $lastTwo = $count >= 2 ? $parts[$count - 2] . '.' . $parts[$count - 1] : $clean;
    $keep = in_array($lastTwo, $multiTlds, true) ? 3 : 2;
    $domain = $count > $keep ? implode('.', array_slice($parts, -$keep)) : $clean;

    return ['host' => $host, 'domain' => $domain, 'email' => 'info@' . $domain];
}

function verifyCsrf(): void
{
    $posted = $_POST['csrf_token'] ?? '';
    if (!is_string($posted) || !hash_equals($_SESSION['csrf_token'] ?? '', $posted)) {
        throw new RuntimeException('Invalid security token. Please refresh the page and try again.');
    }
}

function safeTempFile(string $prefix = 'pdfsig_'): string
{
    $path = tempnam(sys_get_temp_dir(), $prefix);
    if ($path === false) {
        throw new RuntimeException('Unable to create a temporary file on the server.');
    }
    return $path;
}

function cleanupFiles(array $paths): void
{
    foreach ($paths as $p) {
        if (is_string($p) && $p !== '' && is_file($p)) {
            @unlink($p);
        }
    }
}

/**
 * Generates a unique 8-character uppercase alphanumeric serial (A-Z, 0-9),
 * checking serial.txt to avoid collisions.
 */
function generateUniqueAlphaSerial(string $logFile, int $length = 8): string
{
    $chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    $maxIdx = strlen($chars) - 1;
    $existing = is_file($logFile) ? (string)@file_get_contents($logFile) : '';

    for ($attempt = 0; $attempt < 50; $attempt++) {
        $sl = '';
        for ($i = 0; $i < $length; $i++) {
            $sl .= $chars[random_int(0, $maxIdx)];
        }
        if ($existing === '' || strpos($existing, $sl) === false) {
            return $sl;
        }
    }
    return strtoupper(substr(str_pad(base_convert((string)time(), 10, 36), 4, '0', STR_PAD_LEFT) . bin2hex(random_bytes(2)), -$length));
}

/**
 * Generates an RSA 2048-bit X.509 certificate with an 8-hex-character cert serial
 * and a unique 8-character alphanumeric tracking serial (A-Z, 0-9).
 * @return array{cert: string, key: string, serial: string, cert_serial_hex: string, fingerprint: string, valid_from: string, valid_to: string}
 */
function createSigningCertificate(string $commonName, string $orgName, string $location, string $email): array
{
    if (!extension_loaded('openssl')) {
        throw new RuntimeException('PHP OpenSSL extension is required but not enabled on this server.');
    }

    $privKey = openssl_pkey_new([
        'private_key_bits' => 2048,
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
    ]);
    if ($privKey === false) {
        throw new RuntimeException('Failed to initialize signing key: ' . (openssl_error_string() ?: 'unknown error'));
    }

    $dn = array_filter([
        'countryName'      => 'BD',
        'localityName'     => trim($location) ?: 'Dhaka, Bangladesh',
        'organizationName' => trim($orgName),
        'commonName'       => trim($commonName) ?: 'Authorized Signer',
        'emailAddress'     => trim($email),
    ], static fn($v) => $v !== '');

    $csr = openssl_csr_new($dn, $privKey, ['digest_alg' => 'sha256']);
    if ($csr === false) {
        throw new RuntimeException('Failed to create signing request: ' . (openssl_error_string() ?: 'unknown error'));
    }

    // X.509 ASN.1 serial must be an integer (displayed in hex): 8 hex chars (0x10000000 - 0x7FFFFFFF)
    $serialInt = random_int(0x10000000, 0x7FFFFFFF);
    $x509 = openssl_csr_sign($csr, null, $privKey, 365, ['digest_alg' => 'sha256'], $serialInt);
    if ($x509 === false) {
        throw new RuntimeException('Failed to create certificate: ' . (openssl_error_string() ?: 'unknown error'));
    }

    $certPem = '';
    $keyPem = '';
    if (!openssl_x509_export($x509, $certPem) || !openssl_pkey_export($privKey, $keyPem)) {
        throw new RuntimeException('Failed to export signing credentials.');
    }

    $parsed = @openssl_x509_parse($certPem) ?: [];
    $certSerialHex = strtoupper((string)($parsed['serialNumberHex'] ?? dechex($serialInt)));
    $fpRaw = @openssl_x509_fingerprint($certPem, 'sha256');
    $fpFormatted = $fpRaw ? strtoupper(implode(':', str_split($fpRaw, 2))) : '';

    $alphaSerial = generateUniqueAlphaSerial(__DIR__ . '/serial.txt', 8);

    return [
        'cert'            => $certPem,
        'key'             => $keyPem,
        'serial'          => $alphaSerial,
        'cert_serial_hex' => $certSerialHex,
        'fingerprint'     => $fpFormatted,
        'valid_from'      => isset($parsed['validFrom_time_t']) ? date('Y-m-d H:i:s O', $parsed['validFrom_time_t']) : '',
        'valid_to'        => isset($parsed['validTo_time_t']) ? date('Y-m-d H:i:s O', $parsed['validTo_time_t']) : '',
    ];
}

/**
 * Pure-PHP PDF Digital Signer supporting classic xref tables (PDF 1.0-1.4)
 * and PDF 1.5+ /Type /XRef & /Type /ObjStm streams via incremental updates.
 */
class PdfDigitalSigner
{
    private string $pdf;
    private int $origLen;
    private int $prevStartXref = 0;
    private int $xrefSize = 0;
    private int $rootObjId = 0;
    private bool $isXrefStream = false;

    /** @var array<int, int> */
    private array $objectOffsets = [];
    /** @var array<int, array{stm: int, idx: int}> */
    private array $compressedObjects = [];
    /** @var array<int, array<int, string>> */
    private array $objStmCache = [];

    /** @var array<int, string> */
    private array $newObjects = [];
    private int $nextObjId = 1;

    public function __construct(string $pdfBytes)
    {
        if (strpos($pdfBytes, '%PDF-') === false) {
            throw new RuntimeException('Uploaded file does not appear to be a valid PDF document.');
        }
        $this->pdf = $pdfBytes;
        $this->origLen = strlen($pdfBytes);
        $this->parseXrefChain();
    }

    public static function maybeDecompressWithQpdf(string $pdfBytes): string
    {
        if (preg_match('/startxref\s+(\d+)\s+%%EOF/s', substr($pdfBytes, -4096), $m)) {
            $offset = (int)$m[1];
            if (strpos(ltrim(substr($pdfBytes, $offset, 32)), 'xref') === 0) {
                return $pdfBytes;
            }
        }

        $qpdf = trim((string)@shell_exec('command -v qpdf 2>/dev/null'));
        if ($qpdf === '') {
            return $pdfBytes;
        }

        $in = safeTempFile('qpdf_in_');
        $out = safeTempFile('qpdf_out_');
        try {
            file_put_contents($in, $pdfBytes);
            $cmd = escapeshellcmd($qpdf) . ' --object-streams=disable --qdf ' . escapeshellarg($in) . ' ' . escapeshellarg($out) . ' 2>/dev/null';
            @exec($cmd, $dummy, $rc);
            if ($rc === 0 && is_file($out) && filesize($out) > 100) {
                $converted = file_get_contents($out);
                if ($converted !== false && strpos($converted, '%PDF-') !== false) {
                    return $converted;
                }
            }
            return $pdfBytes;
        } finally {
            cleanupFiles([$in, $out]);
        }
    }

    private function parseXrefChain(): void
    {
        if (!preg_match_all('/startxref\s+(\d+)\s+%%EOF/s', substr($this->pdf, max(0, $this->origLen - 8192)), $matches)) {
            throw new RuntimeException('Could not locate startxref %%EOF marker in the PDF.');
        }
        $lastOffset = (int)end($matches[1]);
        $this->prevStartXref = $lastOffset;

        $visited = [];
        $offset = $lastOffset;
        $firstSection = true;

        while ($offset > 0 && !isset($visited[$offset])) {
            $visited[$offset] = true;
            $head = substr($this->pdf, $offset, 64);

            if (preg_match('/^\s*xref\b/s', $head) === 1) {
                $trailerPos = strpos($this->pdf, 'trailer', $offset);
                if ($trailerPos === false) {
                    throw new RuntimeException('Malformed PDF: missing trailer dictionary after xref table.');
                }
                $this->parseXrefTableEntries(substr($this->pdf, $offset, $trailerPos - $offset));

                $dictStart = strpos($this->pdf, '<<', $trailerPos);
                if ($dictStart === false) {
                    throw new RuntimeException('Malformed PDF: missing trailer << dictionary.');
                }
                $trailerDict = $this->extractBalancedDict($this->pdf, $dictStart);

                if (preg_match('/\/Encrypt\b/', $trailerDict) === 1) {
                    throw new RuntimeException('This PDF is encrypted/password-protected and cannot be signed without decrypting it first.');
                }

                if ($firstSection) {
                    $this->isXrefStream = false;
                    if (preg_match('/\/Size\s+(\d+)/', $trailerDict, $sm)) {
                        $this->xrefSize = (int)$sm[1];
                    }
                    if (preg_match('/\/Root\s+(\d+)\s+\d+\s+R/', $trailerDict, $rm)) {
                        $this->rootObjId = (int)$rm[1];
                    }
                    $firstSection = false;
                }

                if (preg_match('/\/XRefStm\s+(\d+)/', $trailerDict, $xsm)) {
                    $stmOff = (int)$xsm[1];
                    if ($stmOff > 0 && !isset($visited[$stmOff])) {
                        $this->parseXrefStreamAt($stmOff, false);
                        $visited[$stmOff] = true;
                    }
                }

                if (preg_match('/\/Prev\s+(\d+)/', $trailerDict, $pm)) {
                    $offset = (int)$pm[1];
                } else {
                    break;
                }
            } elseif (preg_match('/^\s*\d+\s+\d+\s+obj\b/s', $head) === 1) {
                if ($firstSection) {
                    $this->isXrefStream = true;
                }
                $prev = $this->parseXrefStreamAt($offset, $firstSection);
                $firstSection = false;
                if ($prev !== null && $prev > 0) {
                    $offset = $prev;
                } else {
                    break;
                }
            } else {
                throw new RuntimeException('Unrecognized PDF cross-reference format at offset ' . $offset . '.');
            }
        }

        if ($this->rootObjId <= 0 || $this->xrefSize <= 0) {
            throw new RuntimeException('Could not locate PDF /Root catalog or /Size.');
        }

        $maxOffsetId = !empty($this->objectOffsets) ? max(array_keys($this->objectOffsets)) : 0;
        $maxCompId   = !empty($this->compressedObjects) ? max(array_keys($this->compressedObjects)) : 0;
        $this->nextObjId = max($this->xrefSize, $maxOffsetId + 1, $maxCompId + 1);
    }

    private function parseXrefStreamAt(int $offset, bool $captureTrailerMeta): ?int
    {
        $dictStart = strpos($this->pdf, '<<', $offset);
        if ($dictStart === false) {
            throw new RuntimeException('Malformed PDF XRef stream: missing dictionary.');
        }
        $dict = $this->extractBalancedDict($this->pdf, $dictStart);

        if (preg_match('/\/Type\s*\/XRef\b/', $dict) !== 1) {
            throw new RuntimeException('Expected /Type /XRef stream object at offset ' . $offset . '.');
        }
        if (preg_match('/\/Encrypt\b/', $dict) === 1) {
            throw new RuntimeException('This PDF is encrypted/password-protected and cannot be signed without decrypting it first.');
        }

        $size = 0;
        if (preg_match('/\/Size\s+(\d+)/', $dict, $sm)) {
            $size = (int)$sm[1];
        }

        if ($captureTrailerMeta) {
            if ($size > 0) {
                $this->xrefSize = $size;
            }
            if (preg_match('/\/Root\s+(\d+)\s+\d+\s+R/', $dict, $rm)) {
                $this->rootObjId = (int)$rm[1];
            }
        }

        $w = [1, 2, 1];
        if (preg_match('/\/W\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s*\]/', $dict, $wm)) {
            $w = [(int)$wm[1], (int)$wm[2], (int)$wm[3]];
        }
        $entrySize = $w[0] + $w[1] + $w[2];
        if ($entrySize <= 0) {
            throw new RuntimeException('Invalid /W array in PDF XRef stream.');
        }

        $indexPairs = [];
        if (preg_match('/\/Index\s*\[(.*?)\]/s', $dict, $im)) {
            if (preg_match_all('/\d+/', $im[1], $nums)) {
                $vals = array_map('intval', $nums[0]);
                for ($i = 0; $i + 1 < count($vals); $i += 2) {
                    $indexPairs[] = [$vals[$i], $vals[$i + 1]];
                }
            }
        }
        if (empty($indexPairs)) {
            $indexPairs[] = [0, $size];
        }

        $rawStream = $this->extractStreamBytes($this->pdf, $dictStart + strlen($dict), $dict);
        $data = $this->decodeStream($rawStream, $dict);

        $pos = 0;
        $dataLen = strlen($data);
        foreach ($indexPairs as [$startObj, $count]) {
            for ($j = 0; $j < $count; $j++) {
                if ($pos + $entrySize > $dataLen) {
                    break;
                }
                $objId = $startObj + $j;
                $type = $w[0] === 0 ? 1 : self::readBigEndianUint($data, $pos, $w[0]);
                $f2   = $w[1] === 0 ? 0 : self::readBigEndianUint($data, $pos + $w[0], $w[1]);
                $f3   = $w[2] === 0 ? 0 : self::readBigEndianUint($data, $pos + $w[0] + $w[1], $w[2]);
                $pos += $entrySize;

                if (isset($this->objectOffsets[$objId]) || isset($this->compressedObjects[$objId])) {
                    continue;
                }

                if ($type === 1) {
                    $this->objectOffsets[$objId] = $f2;
                } elseif ($type === 2) {
                    $this->compressedObjects[$objId] = ['stm' => $f2, 'idx' => $f3];
                }
            }
        }

        if (preg_match('/\/Prev\s+(\d+)/', $dict, $pm)) {
            return (int)$pm[1];
        }
        return null;
    }

    private static function readBigEndianUint(string $bytes, int $offset, int $len): int
    {
        $val = 0;
        for ($i = 0; $i < $len; $i++) {
            $val = ($val << 8) | ord($bytes[$offset + $i]);
        }
        return $val;
    }

    private function extractStreamBytes(string $src, int $afterDictPos, string $dict): string
    {
        $streamKw = strpos($src, 'stream', $afterDictPos);
        if ($streamKw === false) {
            throw new RuntimeException('Malformed PDF stream object: missing stream keyword.');
        }
        $dataStart = $streamKw + 6;
        if (substr($src, $dataStart, 2) === "\r\n") {
            $dataStart += 2;
        } elseif (isset($src[$dataStart]) && ($src[$dataStart] === "\n" || $src[$dataStart] === "\r")) {
            $dataStart += 1;
        }

        if (preg_match('/\/Length\s+(\d+)\b(?!\s+\d+\s+R)/', $dict, $lm)) {
            $len = (int)$lm[1];
            if ($len > 0 && $dataStart + $len <= strlen($src)) {
                return substr($src, $dataStart, $len);
            }
        }

        $endKw = strpos($src, 'endstream', $dataStart);
        if ($endKw === false) {
            throw new RuntimeException('Malformed PDF stream object: missing endstream keyword.');
        }
        $slice = substr($src, $dataStart, $endKw - $dataStart);
        if (substr($slice, -2) === "\r\n") {
            $slice = substr($slice, 0, -2);
        } elseif (substr($slice, -1) === "\n" || substr($slice, -1) === "\r") {
            $slice = substr($slice, 0, -1);
        }
        return $slice;
    }

    private function decodeStream(string $raw, string $dict): string
    {
        $data = $raw;
        if (preg_match('/\/Filter\s*\/FlateDecode\b/', $dict) || preg_match('/\/Filter\s*\[\s*\/FlateDecode\s*\]/', $dict)) {
            if (!function_exists('gzuncompress') || !function_exists('gzinflate')) {
                throw new RuntimeException('PHP zlib extension is not enabled on this server (required for FlateDecode PDF 1.5+ streams).');
            }
            $decoded = @gzuncompress($raw);
            if ($decoded === false && strlen($raw) > 2) {
                $decoded = @gzinflate(substr($raw, 2));
            }
            if ($decoded === false) {
                $decoded = @gzinflate($raw);
            }
            if ($decoded === false) {
                $alt = ltrim($raw, "\r\n");
                $decoded = @gzuncompress($alt);
                if ($decoded === false && strlen($alt) > 2) {
                    $decoded = @gzinflate(substr($alt, 2));
                }
            }
            if ($decoded === false) {
                $hexHead = strtoupper(bin2hex(substr($raw, 0, 8)));
                throw new RuntimeException(
                    'Failed to decompress FlateDecode PDF stream (len=' . strlen($raw) . ', head=0x' . $hexHead . ').'
                );
            }
            $data = $decoded;
        } elseif (preg_match('/\/Filter\s*\/([A-Za-z0-9]+)/', $dict, $fm) && $fm[1] !== 'FlateDecode') {
            throw new RuntimeException('Unsupported PDF stream filter: /' . $fm[1]);
        }

        $predictor = 1;
        $columns = 1;
        if (preg_match('/\/Predictor\s+(\d+)/', $dict, $pm)) {
            $predictor = (int)$pm[1];
        }
        if (preg_match('/\/Columns\s+(\d+)/', $dict, $cm)) {
            $columns = max(1, (int)$cm[1]);
        }
        if ($predictor >= 10) {
            $data = self::decodePngPredictor($data, $columns);
        }

        return $data;
    }

    private static function decodePngPredictor(string $data, int $columns): string
    {
        $rowSize = $columns + 1;
        $len = strlen($data);
        $out = '';
        $prevRow = array_fill(0, $columns, 0);

        for ($offset = 0; $offset < $len; $offset += $rowSize) {
            $actualCols = ($offset + $rowSize > $len) ? ($len - $offset - 1) : $columns;
            if ($actualCols <= 0) {
                break;
            }

            $filter = ord($data[$offset]);
            $currRow = array_fill(0, $columns, 0);

            for ($i = 0; $i < $actualCols; $i++) {
                $raw = ord($data[$offset + 1 + $i]);
                $left = $i > 0 ? $currRow[$i - 1] : 0;
                $up = $prevRow[$i];
                $upLeft = $i > 0 ? $prevRow[$i - 1] : 0;

                switch ($filter) {
                    case 0:
                        $val = $raw;
                        break;
                    case 1:
                        $val = ($raw + $left) & 0xFF;
                        break;
                    case 2:
                        $val = ($raw + $up) & 0xFF;
                        break;
                    case 3:
                        $val = ($raw + (($left + $up) >> 1)) & 0xFF;
                        break;
                    case 4:
                        $p = $left + $up - $upLeft;
                        $pa = abs($p - $left);
                        $pb = abs($p - $up);
                        $pc = abs($p - $upLeft);
                        $pr = ($pa <= $pb && $pa <= $pc) ? $left : ($pb <= $pc ? $up : $upLeft);
                        $val = ($raw + $pr) & 0xFF;
                        break;
                    default:
                        $val = $raw;
                }
                $currRow[$i] = $val;
                $out .= chr($val);
            }
            $prevRow = $currRow;
        }

        return $out;
    }

    private function parseXrefTableEntries(string $xrefChunk): void
    {
        $lines = preg_split('/\r\n|\r|\n/', trim($xrefChunk));
        if (!$lines) {
            return;
        }
        $i = (isset($lines[0]) && trim($lines[0]) === 'xref') ? 1 : 0;
        $n = count($lines);
        while ($i < $n) {
            $line = trim($lines[$i]);
            if ($line === '') {
                $i++;
                continue;
            }
            if (preg_match('/^(\d+)\s+(\d+)$/', $line, $m)) {
                $startObj = (int)$m[1];
                $count = (int)$m[2];
                $i++;
                for ($j = 0; $j < $count && $i < $n; $j++, $i++) {
                    if (preg_match('/^(\d{10})\s+(\d{5})\s+([nf])$/', trim($lines[$i]), $em)) {
                        $objId = $startObj + $j;
                        if ($em[3] === 'n' && !isset($this->objectOffsets[$objId]) && !isset($this->compressedObjects[$objId])) {
                            $this->objectOffsets[$objId] = (int)$em[1];
                        }
                    }
                }
            } else {
                $i++;
            }
        }
    }

    private function extractBalancedDict(string $src, int $startPos): string
    {
        $len = strlen($src);
        $depth = 0;
        $i = $startPos;
        while ($i < $len - 1) {
            $pair = $src[$i] . $src[$i + 1];
            if ($pair === '<<') {
                $depth++;
                $i += 2;
                continue;
            }
            if ($pair === '>>') {
                $depth--;
                $i += 2;
                if ($depth === 0) {
                    return substr($src, $startPos, $i - $startPos);
                }
                continue;
            }
            $i++;
        }
        throw new RuntimeException('Malformed PDF dictionary: unmatched << >>.');
    }

    private function getObjectBody(int $objId): string
    {
        if (isset($this->objectOffsets[$objId])) {
            $off = $this->objectOffsets[$objId];
            $chunk = substr($this->pdf, $off, 131072);
            $endPos = strpos($chunk, 'endobj');
            if ($endPos === false) {
                $chunk = substr($this->pdf, $off);
                $endPos = strpos($chunk, 'endobj');
                if ($endPos === false) {
                    throw new RuntimeException("Could not find endobj for PDF object {$objId}.");
                }
            }
            $objStr = substr($chunk, 0, $endPos);
            if (preg_match('/^\s*\d+\s+\d+\s+obj\b/s', $objStr, $m)) {
                return trim(substr($objStr, strlen($m[0])));
            }
            return trim($objStr);
        }

        if (isset($this->compressedObjects[$objId])) {
            $stmId = $this->compressedObjects[$objId]['stm'];
            if (!isset($this->objStmCache[$stmId])) {
                $this->loadObjectStream($stmId);
            }
            if (isset($this->objStmCache[$stmId][$objId])) {
                return $this->objStmCache[$stmId][$objId];
            }
            throw new RuntimeException("Compressed PDF object {$objId} not found inside object stream {$stmId}.");
        }

        throw new RuntimeException("PDF object {$objId} not found.");
    }

    private function loadObjectStream(int $stmObjId): void
    {
        if (!isset($this->objectOffsets[$stmObjId])) {
            throw new RuntimeException("Object stream {$stmObjId} not found in xref.");
        }
        $off = $this->objectOffsets[$stmObjId];
        $dictStart = strpos($this->pdf, '<<', $off);
        if ($dictStart === false) {
            throw new RuntimeException("Malformed object stream {$stmObjId}.");
        }
        $dict = $this->extractBalancedDict($this->pdf, $dictStart);

        if (!preg_match('/\/N\s+(\d+)/', $dict, $nm) || !preg_match('/\/First\s+(\d+)/', $dict, $fm)) {
            throw new RuntimeException("Malformed object stream {$stmObjId}: missing /N or /First.");
        }
        $n = (int)$nm[1];
        $first = (int)$fm[1];

        $raw = $this->extractStreamBytes($this->pdf, $dictStart + strlen($dict), $dict);
        $data = $this->decodeStream($raw, $dict);

        preg_match_all('/\d+/', substr($data, 0, $first), $nums);
        $pairs = array_map('intval', $nums[0]);

        $entries = [];
        for ($i = 0; $i < $n && ($i * 2 + 1) < count($pairs); $i++) {
            $entries[] = [$pairs[$i * 2], $pairs[$i * 2 + 1]];
        }
        $map = [];
        $total = count($entries);
        for ($i = 0; $i < $total; $i++) {
            $id = $entries[$i][0];
            $absStart = $first + $entries[$i][1];
            $absEnd = ($i + 1 < $total) ? ($first + $entries[$i + 1][1]) : strlen($data);
            $map[$id] = trim(substr($data, $absStart, $absEnd - $absStart));
        }
        $this->objStmCache[$stmObjId] = $map;
    }

    private function getFirstPageObjectId(): int
    {
        $rootBody = $this->getObjectBody($this->rootObjId);
        if (!preg_match('/\/Pages\s+(\d+)\s+\d+\s+R/', $rootBody, $m)) {
            throw new RuntimeException('Could not locate /Pages reference in PDF catalog.');
        }
        $nodeId = (int)$m[1];
        for ($depth = 0; $depth < 32; $depth++) {
            $body = $this->getObjectBody($nodeId);
            if (preg_match('/\/Type\s*\/Page\b(?!s)/', $body)) {
                return $nodeId;
            }
            if (preg_match('/\/Kids\s*\[\s*(\d+)\s+\d+\s+R/s', $body, $km)) {
                $nodeId = (int)$km[1];
                continue;
            }
            break;
        }
        throw new RuntimeException('No pages found in PDF.');
    }

    private static function pdfString(string $text): string
    {
        $ascii = iconv('UTF-8', 'Windows-1252//TRANSLIT//IGNORE', $text);
        if ($ascii === false) {
            $ascii = preg_replace('/[^\x20-\x7E]/', '?', $text) ?? '';
        }
        $escaped = str_replace(['\\', '(', ')', "\r", "\n"], ['\\\\', '\\(', '\\)', '\\r', '\\n'], $ascii);
        return '(' . $escaped . ')';
    }

    private static function packUintBigEndian(int $val, int $bytes): string
    {
        $out = '';
        for ($i = $bytes - 1; $i >= 0; $i--) {
            $out .= chr(($val >> ($i * 8)) & 0xFF);
        }
        return $out;
    }

    public function sign(string $certPem, string $privKeyPem, array $meta): string
    {
        $targetPageObjId = $this->getFirstPageObjectId();

        $signerName = trim($meta['name'] ?? '');
        $reason     = trim($meta['reason'] ?? '');
        $location   = trim($meta['location'] ?? '');
        $contact    = trim($meta['contact'] ?? '');
        $tzOffset   = date('O');
        $pdfDate    = 'D:' . date('YmdHis') . substr($tzOffset, 0, 3) . "'" . substr($tzOffset, 3, 2) . "'";

        $sigObjId    = $this->nextObjId++;
        $widgetObjId = $this->nextObjId++;
        $fieldName   = 'Signature_' . substr(bin2hex(random_bytes(4)), 0, 8);

        $byteRangePlaceholder = '[0 0000000000 0000000000 0000000000]';
        $contentsPlaceholder  = '<' . str_repeat('0', SIG_RESERVE_BYTES * 2) . '>';

        $sigDict = "<< /Type /Sig\n"
            . "  /Filter /Adobe.PPKLite\n"
            . "  /SubFilter /adbe.pkcs7.detached\n"
            . "  /ByteRange {$byteRangePlaceholder}\n"
            . "  /Contents {$contentsPlaceholder}\n"
            . "  /M " . self::pdfString($pdfDate) . "\n";
        if ($signerName !== '') {
            $sigDict .= '  /Name ' . self::pdfString($signerName) . "\n";
        }
        if ($reason !== '') {
            $sigDict .= '  /Reason ' . self::pdfString($reason) . "\n";
        }
        if ($location !== '') {
            $sigDict .= '  /Location ' . self::pdfString($location) . "\n";
        }
        if ($contact !== '') {
            $sigDict .= '  /ContactInfo ' . self::pdfString($contact) . "\n";
        }
        $sigDict .= '>>';
        $this->newObjects[$sigObjId] = $sigDict;

        $this->newObjects[$widgetObjId] = "<< /Type /Annot\n"
            . "  /Subtype /Widget\n"
            . "  /FT /Sig\n"
            . "  /T ({$fieldName})\n"
            . "  /V {$sigObjId} 0 R\n"
            . "  /P {$targetPageObjId} 0 R\n"
            . "  /Rect [0 0 0 0]\n"
            . "  /F 132\n"
            . '>>';

        $this->newObjects[$targetPageObjId] = $this->addAnnotToPage($this->getObjectBody($targetPageObjId), $widgetObjId);
        $this->newObjects[$this->rootObjId] = $this->addSigFieldToRoot($this->getObjectBody($this->rootObjId), $widgetObjId);

        ksort($this->newObjects);
        $append = "\n";
        $newOffsets = [];
        $baseOffset = $this->origLen;

        foreach ($this->newObjects as $objId => $body) {
            $newOffsets[$objId] = $baseOffset + strlen($append);
            $append .= "{$objId} 0 obj\n{$body}\nendobj\n";
        }

        if ($this->isXrefStream) {
            $xrefObjId = $this->nextObjId++;
            $xrefOffset = $baseOffset + strlen($append);
            $newOffsets[$xrefObjId] = $xrefOffset;
            ksort($newOffsets);

            $indexPairs = [0, 1];
            $streamData = "\x00\x00\x00\x00\x00\x00\xFF\xFF";

            $ids = array_keys($newOffsets);
            $i = 0;
            $n = count($ids);
            while ($i < $n) {
                $start = $ids[$i];
                $end = $start;
                while ($i + 1 < $n && $ids[$i + 1] === $end + 1) {
                    $i++;
                    $end = $ids[$i];
                }
                $indexPairs[] = $start;
                $indexPairs[] = $end - $start + 1;
                for ($id = $start; $id <= $end; $id++) {
                    $streamData .= "\x01" . self::packUintBigEndian($newOffsets[$id], 5) . "\x00\x00";
                }
                $i++;
            }

            $newSize = max($this->xrefSize, $this->nextObjId);
            $indexStr = implode(' ', $indexPairs);
            $streamLen = strlen($streamData);

            $append .= "{$xrefObjId} 0 obj\n"
                . "<< /Type /XRef /Size {$newSize} /Root {$this->rootObjId} 0 R /Prev {$this->prevStartXref} /W [1 5 2] /Index [{$indexStr}] /Length {$streamLen} >>\n"
                . "stream\n{$streamData}\nendstream\nendobj\n"
                . "startxref\n{$xrefOffset}\n%%EOF\n";
        } else {
            $xrefOffset = $baseOffset + strlen($append);
            $append .= "xref\n0 1\n0000000000 65535 f \n";

            $ids = array_keys($newOffsets);
            $i = 0;
            $n = count($ids);
            while ($i < $n) {
                $start = $ids[$i];
                $end = $start;
                while ($i + 1 < $n && $ids[$i + 1] === $end + 1) {
                    $i++;
                    $end = $ids[$i];
                }
                $append .= $start . ' ' . ($end - $start + 1) . "\n";
                for ($id = $start; $id <= $end; $id++) {
                    $append .= sprintf("%010d 00000 n \n", $newOffsets[$id]);
                }
                $i++;
            }

            $newSize = max($this->xrefSize, $this->nextObjId);
            $append .= "trailer\n<< /Size {$newSize} /Root {$this->rootObjId} 0 R /Prev {$this->prevStartXref} >>\n"
                . "startxref\n{$xrefOffset}\n%%EOF\n";
        }

        $fullPdf = $this->pdf . $append;

        $sigObjStart = $newOffsets[$sigObjId];
        $brPos = strpos($fullPdf, $byteRangePlaceholder, $sigObjStart);
        $cPos  = strpos($fullPdf, $contentsPlaceholder, $sigObjStart);
        if ($brPos === false || $cPos === false) {
            throw new RuntimeException('Internal error: could not locate signature placeholders.');
        }

        $contentsStart = $cPos;
        $contentsEnd   = $cPos + strlen($contentsPlaceholder);
        $realByteRange = sprintf('[0 %010d %010d %010d]', $contentsStart, $contentsEnd, strlen($fullPdf) - $contentsEnd);
        $fullPdf = substr_replace($fullPdf, $realByteRange, $brPos, strlen($byteRangePlaceholder));

        $dataFile = safeTempFile('pdfdata_');
        $sigFile  = safeTempFile('pdfsig_');
        $certFile = safeTempFile('pdfcert_');
        $keyFile  = safeTempFile('pdfkey_');

        try {
            file_put_contents($dataFile, substr($fullPdf, 0, $contentsStart) . substr($fullPdf, $contentsEnd));
            file_put_contents($certFile, $certPem);
            file_put_contents($keyFile, $privKeyPem);

            $privKeyRes = openssl_pkey_get_private('file://' . $keyFile);
            if ($privKeyRes === false) {
                throw new RuntimeException('Failed to load signing key.');
            }

            if (!openssl_pkcs7_sign($dataFile, $sigFile, 'file://' . $certFile, $privKeyRes, [], PKCS7_BINARY | PKCS7_DETACHED)) {
                throw new RuntimeException('PDF signing failed: ' . (openssl_error_string() ?: 'unknown error'));
            }

            $smime = file_get_contents($sigFile);
            if ($smime === false) {
                throw new RuntimeException('Failed to read generated signature.');
            }

            $b64 = '';
            if (preg_match('/Content-Type:\s*application\/(?:x-)?pkcs7-signature[^\r\n]*[\s\S]*?\r?\n\r?\n([A-Za-z0-9+\/=\r\n]+?)(?:\r?\n--|$)/i', $smime, $sm)) {
                $b64 = $sm[1];
            } else {
                $parts = preg_split("/\r?\n\r?\n/", $smime);
                if (is_array($parts) && count($parts) >= 2) {
                    $b64 = preg_replace('/\r?\n--.*$/s', '', (string)end($parts)) ?? (string)end($parts);
                }
            }

            $der = base64_decode(preg_replace('/\s+/', '', $b64) ?? '', true);
            if ($der === false || $der === '') {
                throw new RuntimeException('Failed to decode PKCS#7 DER signature.');
            }
            if (strlen($der) > SIG_RESERVE_BYTES) {
                throw new RuntimeException('Signature exceeds reserved container size.');
            }

            $paddedHex = str_pad(strtoupper(bin2hex($der)), SIG_RESERVE_BYTES * 2, '0', STR_PAD_RIGHT);
            return substr_replace($fullPdf, $paddedHex, $contentsStart + 1, SIG_RESERVE_BYTES * 2);
        } finally {
            cleanupFiles([$dataFile, $sigFile, $certFile, $keyFile]);
        }
    }

    private function addAnnotToPage(string $pageBody, int $widgetObjId): string
    {
        if (preg_match('/\/Annots\s*\[(.*?)\]/s', $pageBody, $m, PREG_OFFSET_CAPTURE)) {
            $inner = trim($m[1][0]);
            $newInner = $inner === '' ? "{$widgetObjId} 0 R" : "{$inner} {$widgetObjId} 0 R";
            return substr_replace($pageBody, "/Annots [{$newInner}]", $m[0][1], strlen($m[0][0]));
        }
        $pos = strrpos($pageBody, '>>');
        if ($pos === false) {
            throw new RuntimeException('Malformed page dictionary.');
        }
        return substr_replace($pageBody, " /Annots [{$widgetObjId} 0 R] >>", $pos, 2);
    }

    private function addSigFieldToRoot(string $rootBody, int $widgetObjId): string
    {
        if (preg_match('/\/AcroForm\s+(\d+)\s+\d+\s+R/', $rootBody, $m)) {
            $acroId = (int)$m[1];
            $acroBody = $this->getObjectBody($acroId);
            if (preg_match('/\/Fields\s*\[(.*?)\]/s', $acroBody, $fm, PREG_OFFSET_CAPTURE)) {
                $inner = trim($fm[1][0]);
                $newInner = $inner === '' ? "{$widgetObjId} 0 R" : "{$inner} {$widgetObjId} 0 R";
                $acroBody = substr_replace($acroBody, "/Fields [{$newInner}]", $fm[0][1], strlen($fm[0][0]));
            } else {
                $acroBody = substr_replace($acroBody, " /Fields [{$widgetObjId} 0 R] >>", strrpos($acroBody, '>>'), 2);
            }
            $acroBody = preg_match('/\/SigFlags\s+\d+/', $acroBody)
                ? preg_replace('/\/SigFlags\s+\d+/', '/SigFlags 3', $acroBody)
                : substr_replace($acroBody, ' /SigFlags 3 >>', strrpos($acroBody, '>>'), 2);
            $this->newObjects[$acroId] = $acroBody;
            return $rootBody;
        }

        if (preg_match('/\/AcroForm\s*<</', $rootBody, $m, PREG_OFFSET_CAPTURE)) {
            $dictStart = $m[0][1] + strlen($m[0][0]) - 2;
            $acroDict = $this->extractBalancedDict($rootBody, $dictStart);
            $newAcro = $acroDict;
            if (preg_match('/\/Fields\s*\[(.*?)\]/s', $newAcro, $fm, PREG_OFFSET_CAPTURE)) {
                $inner = trim($fm[1][0]);
                $newInner = $inner === '' ? "{$widgetObjId} 0 R" : "{$inner} {$widgetObjId} 0 R";
                $newAcro = substr_replace($newAcro, "/Fields [{$newInner}]", $fm[0][1], strlen($fm[0][0]));
            } else {
                $newAcro = substr_replace($newAcro, " /Fields [{$widgetObjId} 0 R] >>", strrpos($newAcro, '>>'), 2);
            }
            $newAcro = preg_match('/\/SigFlags\s+\d+/', $newAcro)
                ? preg_replace('/\/SigFlags\s+\d+/', '/SigFlags 3', $newAcro)
                : substr_replace($newAcro, ' /SigFlags 3 >>', strrpos($newAcro, '>>'), 2);
            return substr_replace($rootBody, $newAcro, $dictStart, strlen($acroDict));
        }

        $acroId = $this->nextObjId++;
        $this->newObjects[$acroId] = "<< /Fields [{$widgetObjId} 0 R] /SigFlags 3 >>";
        $pos = strrpos($rootBody, '>>');
        if ($pos === false) {
            throw new RuntimeException('Malformed PDF root catalog dictionary.');
        }
        return substr_replace($rootBody, " /AcroForm {$acroId} 0 R >>", $pos, 2);
    }
}


function formatPdfDate(string $pdfDate): string
{
    if (preg_match("/^D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(Z|[+\-]\d{2}'?\d{2}'?)?/", $pdfDate, $m)) {
        $tz = '';
        if (!empty($m[7])) {
            $tz = $m[7] === 'Z' ? ' UTC' : ' ' . str_replace("'", '', $m[7]);
        }
        return "{$m[1]}-{$m[2]}-{$m[3]} {$m[4]}:{$m[5]}:{$m[6]}{$tz}";
    }
    return $pdfDate;
}

/**
 * Cryptographically verifies digital signatures and embedded X.509 certificates in a PDF.
 * @return array<int, array<string, mixed>>
 */
function verifyPdfSignatures(string $pdfBytes): array
{
    $results = [];
    $pdfLen = strlen($pdfBytes);

    if (!preg_match_all('/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/', $pdfBytes, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        return $results;
    }

    $opensslBin = function_exists('shell_exec') ? trim((string)@shell_exec('command -v openssl 2>/dev/null')) : '';

    foreach ($matches as $idx => $m) {
        $brOffset = $m[0][1];
        $r0 = (int)$m[1][0];
        $r1 = (int)$m[2][0];
        $r2 = (int)$m[3][0];
        $r3 = (int)$m[4][0];

        $rangeValid = ($r0 >= 0 && $r1 > 0 && $r2 > ($r0 + $r1) && $r3 > 0 && ($r2 + $r3) <= $pdfLen);
        $coversFullFile = ($r0 === 0 && ($r2 + $r3) === $pdfLen);

        // Anchor strictly on /Contents boundaries ($r1 and $r2) so /ByteRange order never hides metadata
        if ($rangeValid) {
            $beforeStart = max(0, $r1 - 4096);
            $beforeSlice = substr($pdfBytes, $beforeStart, $r1 - $beforeStart);
            $prevEndObj = strrpos($beforeSlice, 'endobj');
            if ($prevEndObj !== false) {
                $beforeSlice = substr($beforeSlice, $prevEndObj + 6);
            }
            $afterSlice = substr($pdfBytes, $r2, 4096);
            $nextEndObj = strpos($afterSlice, 'endobj');
            if ($nextEndObj !== false) {
                $afterSlice = substr($afterSlice, 0, $nextEndObj);
            }
            $window = $beforeSlice . "\n" . $afterSlice;
        } else {
            $windowStart = max(0, $brOffset - 2048);
            $window = substr($pdfBytes, $windowStart, 4096);
        }

        $extract = static function (string $key) use ($window): string {
            if (preg_match('/\/' . $key . '\s*\(((?:\\\\.|[^\\\\()])*)\)/s', $window, $km)) {
                $val = str_replace(['\\(', '\\)', '\\\\', '\\r', '\\n'], ['(', ')', '\\', "\r", "\n"], $km[1]);
                if (substr($val, 0, 2) === "\xFE\xFF") {
                    $utf8 = @iconv('UTF-16BE', 'UTF-8//IGNORE', substr($val, 2));
                    if ($utf8 !== false) {
                        return trim($utf8);
                    }
                }
                return trim($val);
            }
            if (preg_match('/\/' . $key . '\s*<([0-9A-Fa-f\s]+)>/', $window, $hm)) {
                $bin = @hex2bin(preg_replace('/\s+/', '', $hm[1]) ?? '');
                if ($bin !== false) {
                    if (substr($bin, 0, 2) === "\xFE\xFF") {
                        $utf8 = @iconv('UTF-16BE', 'UTF-8//IGNORE', substr($bin, 2));
                        if ($utf8 !== false) {
                            return trim($utf8);
                        }
                    }
                    return trim($bin);
                }
            }
            return '';
        };

        $subFilter = '';
        if (preg_match('/\/SubFilter\s*\/([A-Za-z0-9._-]+)/', $window, $sm)) {
            $subFilter = $sm[1];
        }

        $entry = [
            'index'            => $idx + 1,
            'sub_filter'       => $subFilter ?: 'Unknown',
            'name'             => $extract('Name'),
            'reason'           => $extract('Reason'),
            'location'         => $extract('Location'),
            'contact'          => $extract('ContactInfo'),
            'date'             => formatPdfDate($extract('M')),
            'byte_range'       => [$r0, $r1, $r2, $r3],
            'covers_full_file' => $coversFullFile,
            'integrity'        => 'unknown', // valid | invalid | unknown
            'integrity_note'   => '',
            'trusted_ca'       => null,      // true | false | null
            'cert'             => null,
        ];

        if ($rangeValid) {
            $rawHex = substr($pdfBytes, $r1 + 1, $r2 - $r1 - 2);
            $rawHex = preg_replace('/[^0-9A-Fa-f]/', '', $rawHex) ?? '';
            if (strlen($rawHex) % 2 !== 0) {
                $rawHex .= '0';
            }
            // Keep full padded bytes so BER indefinite-length (30 80 ... 00 00) EOC markers are never stripped
            $der = $rawHex !== '' ? @hex2bin($rawHex) : false;

            if ($der !== false && strlen($der) > 64 && $opensslBin !== '') {
                $derFile  = safeTempFile('ver_der_');
                $dataFile = safeTempFile('ver_dat_');
                $certFile = safeTempFile('ver_crt_');
                try {
                    file_put_contents($derFile, $der);
                    $signedData = substr($pdfBytes, $r0, $r1) . substr($pdfBytes, $r2, $r3);
                    file_put_contents($dataFile, $signedData);

                    // 1. Cryptographic signature/digest integrity check (-noverify skips CA trust check)
                    $outLines = [];
                    $rc = -1;
                    $cmd = escapeshellcmd($opensslBin) . ' cms -verify -inform DER -in ' . escapeshellarg($derFile)
                        . ' -content ' . escapeshellarg($dataFile) . ' -noverify -out /dev/null 2>&1';
                    @exec($cmd, $outLines, $rc);
                    if ($rc !== 0) {
                        $outLines2 = [];
                        $cmd2 = escapeshellcmd($opensslBin) . ' smime -verify -inform DER -in ' . escapeshellarg($derFile)
                            . ' -content ' . escapeshellarg($dataFile) . ' -noverify -out /dev/null 2>&1';
                        @exec($cmd2, $outLines2, $rc);
                    }
                    if ($rc === 0) {
                        $entry['integrity'] = 'valid';
                        $entry['integrity_note'] = $coversFullFile
                            ? 'Cryptographic signature matches and the document has not been modified.'
                            : 'Signature matches the signed revision, but the PDF was updated afterward.';
                    } else {
                        $entry['integrity'] = 'invalid';
                        $entry['integrity_note'] = 'Signature digest verification failed (document may have been altered).';
                    }

                    // 2. Optional system CA trust check (try both cms and smime for CAdES/PKCS#7 compatibility)
                    if ($entry['integrity'] === 'valid') {
                        $dummy = [];
                        $rcTrust = -1;
                        $cmdTrust = escapeshellcmd($opensslBin) . ' cms -verify -inform DER -in ' . escapeshellarg($derFile)
                            . ' -content ' . escapeshellarg($dataFile) . ' -out /dev/null 2>/dev/null';
                        @exec($cmdTrust, $dummy, $rcTrust);
                        if ($rcTrust !== 0) {
                            $dummyS = [];
                            $cmdTrustS = escapeshellcmd($opensslBin) . ' smime -verify -inform DER -in ' . escapeshellarg($derFile)
                                . ' -content ' . escapeshellarg($dataFile) . ' -out /dev/null 2>/dev/null';
                            @exec($cmdTrustS, $dummyS, $rcTrust);
                        }
                        $entry['trusted_ca'] = ($rcTrust === 0);
                    }

                    // 3. Extract and parse X.509 certificate details
                    $dummy2 = [];
                    $rcCert = -1;
                    $cmdCert = escapeshellcmd($opensslBin) . ' pkcs7 -inform DER -in ' . escapeshellarg($derFile)
                        . ' -print_certs -out ' . escapeshellarg($certFile) . ' 2>/dev/null';
                    @exec($cmdCert, $dummy2, $rcCert);
                    if ($rcCert === 0 && is_file($certFile) && filesize($certFile) > 0) {
                        $pemBundle = file_get_contents($certFile) ?: '';
                        // Split multi-cert chain into individual PEM blocks and find the true leaf/signer cert
                        $certBlocks = [];
                        if (preg_match_all('/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/s', $pemBundle, $cbm)) {
                            foreach ($cbm[0] as $pem) {
                                $p = @openssl_x509_parse($pem);
                                if (is_array($p)) {
                                    $certBlocks[] = ['pem' => $pem, 'parsed' => $p];
                                }
                            }
                        }

                        $leaf = null;
                        if (count($certBlocks) === 1) {
                            $leaf = $certBlocks[0];
                        } elseif (count($certBlocks) > 1) {
                            // Collect all issuer DNs so we can pick the certificate NOT acting as an issuer of another cert
                            $issuerSet = [];
                            foreach ($certBlocks as $cb) {
                                $issKey = json_encode($cb['parsed']['issuer'] ?? []);
                                $subjKey = json_encode($cb['parsed']['subject'] ?? []);
                                if ($issKey !== $subjKey) {
                                    $issuerSet[$issKey] = true;
                                }
                            }
                            foreach ($certBlocks as $cb) {
                                $subjKey = json_encode($cb['parsed']['subject'] ?? []);
                                $issKey = json_encode($cb['parsed']['issuer'] ?? []);
                                if ($subjKey !== $issKey && !isset($issuerSet[$subjKey])) {
                                    $leaf = $cb;
                                    break;
                                }
                            }
                            if ($leaf === null) {
                                $leaf = end($certBlocks);
                            }
                        }

                        if ($leaf !== null) {
                            $parsed = $leaf['parsed'];
                            $leafPem = $leaf['pem'];
                            $now = time();
                            $fromTs = $parsed['validFrom_time_t'] ?? 0;
                            $toTs   = $parsed['validTo_time_t'] ?? 0;
                            $timeStatus = 'valid';
                            if ($now < $fromTs) {
                                $timeStatus = 'not_yet_valid';
                            } elseif ($now > $toTs) {
                                $timeStatus = 'expired';
                            }

                            $subj = $parsed['subject'] ?? [];
                            $iss  = $parsed['issuer'] ?? [];
                            $isSelfIssued = ($subj === $iss);

                            $serialVal = '';
                            if (isset($parsed['serialNumberHex']) && $parsed['serialNumberHex'] !== '') {
                                $serialVal = strtoupper((string)$parsed['serialNumberHex']);
                            } elseif (isset($parsed['serialNumber']) && $parsed['serialNumber'] !== '') {
                                $serialVal = (string)$parsed['serialNumber'];
                            }

                            $fpRaw = @openssl_x509_fingerprint($leafPem, 'sha256');
                            $fpFormatted = $fpRaw ? strtoupper(implode(':', str_split($fpRaw, 2))) : '';

                            $entry['cert'] = [
                                'subject_cn'   => (string)($subj['CN'] ?? ''),
                                'subject_o'    => (string)($subj['O'] ?? ''),
                                'subject_l'    => (string)($subj['L'] ?? ''),
                                'subject_c'    => (string)($subj['C'] ?? ''),
                                'email'        => (string)($subj['emailAddress'] ?? ''),
                                'issuer_cn'    => (string)($iss['CN'] ?? ''),
                                'issuer_o'     => (string)($iss['O'] ?? ''),
                                'serial'       => $serialVal,
                                'valid_from'   => $fromTs ? date('Y-m-d H:i', $fromTs) : '',
                                'valid_to'     => $toTs ? date('Y-m-d H:i', $toTs) : '',
                                'time_status'  => $timeStatus,
                                'self_issued'  => $isSelfIssued,
                                'chain_count'  => count($certBlocks),
                                'sig_algo'     => (string)($parsed['signatureTypeSN'] ?? ''),
                                'fingerprint'  => $fpFormatted,
                            ];
                        }
                    }
                } finally {
                    cleanupFiles([$derFile, $dataFile, $certFile]);
                }
            } else {
                $entry['integrity_note'] = $opensslBin === ''
                    ? 'OpenSSL CLI is not available on this server to verify the signature digest.'
                    : 'Could not extract a valid DER PKCS#7 signature blob.';
            }
        } else {
            $entry['integrity'] = 'invalid';
            $entry['integrity_note'] = 'Invalid /ByteRange boundaries in PDF signature dictionary.';
        }

        $results[] = $entry;
    }

    return $results;
}

// ============================================================
// Defaults & Request Handler
// ============================================================
$site = detectHostAndDomain();

$defaultOrg      = $site['host'];
$defaultName     = $site['domain'];
$defaultReason   = 'Document Approval';
$defaultLocation = 'Dhaka, Bangladesh';
$defaultContact  = $site['email'];

$activeMode = 'sign';
$errorMsg = null;
$verifyResults = null;
$verifyFileName = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? 'sign_pdf');
    try {
        verifyCsrf();

        if ($action === 'verify_pdf') {
            $activeMode = 'verify';
            if (empty($_FILES['verify_file']['tmp_name']) || !is_uploaded_file($_FILES['verify_file']['tmp_name'])) {
                throw new RuntimeException('Please choose a PDF file to verify.');
            }
            if (($_FILES['verify_file']['size'] ?? 0) > MAX_UPLOAD_BYTES) {
                throw new RuntimeException('PDF file exceeds the maximum allowed size of 20 MB.');
            }
            $verifyFileName = basename((string)($_FILES['verify_file']['name'] ?? 'document.pdf'));
            $vBytes = file_get_contents($_FILES['verify_file']['tmp_name']);
            if ($vBytes === false || strpos($vBytes, '%PDF-') === false) {
                throw new RuntimeException('Uploaded file does not appear to be a valid PDF.');
            }
            $verifyResults = verifyPdfSignatures($vBytes);
        } else {
            if (empty($_FILES['pdf_file']['tmp_name']) || !is_uploaded_file($_FILES['pdf_file']['tmp_name'])) {
                throw new RuntimeException('Please choose a PDF file to sign.');
            }
            if (($_FILES['pdf_file']['size'] ?? 0) > MAX_UPLOAD_BYTES) {
                throw new RuntimeException('PDF file exceeds the maximum allowed size of 20 MB.');
            }

            $origName = basename((string)($_FILES['pdf_file']['name'] ?? 'document.pdf'));
            $pdfBytes = file_get_contents($_FILES['pdf_file']['tmp_name']);
            if ($pdfBytes === false || strpos($pdfBytes, '%PDF-') === false) {
                throw new RuntimeException('Uploaded file does not appear to be a valid PDF.');
            }

            $pdfBytes = PdfDigitalSigner::maybeDecompressWithQpdf($pdfBytes);

            $orgName  = trim((string)($_POST['org_name'] ?? '')) ?: $defaultOrg;
            $metaName = trim((string)($_POST['meta_name'] ?? '')) ?: $defaultName;
            $reason   = trim((string)($_POST['meta_reason'] ?? '')) ?: $defaultReason;
            $location = trim((string)($_POST['meta_location'] ?? '')) ?: $defaultLocation;
            $contact  = trim((string)($_POST['meta_contact'] ?? '')) ?: $defaultContact;

            $creds = createSigningCertificate($metaName, $orgName, $location, $contact);

            $reasonWithSl = $reason . ' [SL: ' . $creds['serial'] . ']';
            $signer = new PdfDigitalSigner($pdfBytes);
            $signedPdf = $signer->sign($creds['cert'], $creds['key'], [
                'name'     => $metaName,
                'reason'   => $reasonWithSl,
                'location' => $location,
                'contact'  => $contact,
            ]);

            $safeOut = preg_replace('/[^A-Za-z0-9._-]+/', '_', pathinfo($origName, PATHINFO_FILENAME)) ?: 'document';
            $outFilename = 'signed_' . $safeOut . '.pdf';
            $fileMd5 = strtoupper(md5($signedPdf));
            $signedAt = date('Y-m-d H:i:s O');

            // Record signature log in serial.txt in the current directory
            $logEntry = "========================================\n"
                . "Serial Number (SL) : {$creds['serial']}\n"
                . "X.509 Cert Serial  : {$creds['cert_serial_hex']}\n"
                . "Signed At          : {$signedAt}\n"
                . "Original File      : {$origName}\n"
                . "Signed File        : {$outFilename}\n"
                . "Signed File MD5    : {$fileMd5}\n"
                . "SHA-256 Fingerprint: {$creds['fingerprint']}\n"
                . "Organization       : {$orgName}\n"
                . "Signer Name        : {$metaName}\n"
                . "Reason             : {$reason}\n"
                . "Location           : {$location}\n"
                . "Contact Info       : {$contact}\n"
                . "Valid From         : {$creds['valid_from']}\n"
                . "Valid To           : {$creds['valid_to']}\n"
                . "\n";
            @file_put_contents(__DIR__ . '/serial.txt', $logEntry, FILE_APPEND | LOCK_EX);

            header('Content-Type: application/pdf');
            header('Content-Disposition: attachment; filename="' . $outFilename . '"');
            header('Content-Length: ' . strlen($signedPdf));
            echo $signedPdf;
            exit;
        }
    } catch (Throwable $e) {
        $errorMsg = $e->getMessage();
    }
}

$hasOpenSsl = extension_loaded('openssl');
$hasZlib = extension_loaded('zlib');
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sign PDF — <?php echo h($site['domain']); ?></title>
<style>
  :root {
    --bg: #f3f6fb;
    --card: #ffffff;
    --text: #162033;
    --muted: #64748b;
    --border: #d8e1ec;
    --primary: #1d4ed8;
    --primary-hover: #1e40af;
    --ok-bg: #ecfdf5;
    --ok-text: #065f46;
    --err-bg: #fef2f2;
    --err-text: #991b1b;
    --radius: 12px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    display: flex;
    align-items: flex-start;
    justify-content: center;
    padding: 36px 16px 48px;
  }
  .wrap { width: 100%; max-width: 680px; }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 18px;
  }
  header h1 { margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }
  header p { margin: 2px 0 0; color: var(--muted); font-size: 0.9rem; }
  .badges { display: flex; gap: 6px; flex-wrap: wrap; }
  .badge {
    font-size: 0.74rem;
    padding: 3px 9px;
    border-radius: 999px;
    background: #e2e8f0;
    color: #334155;
    font-weight: 600;
  }
  .badge.ok { background: var(--ok-bg); color: var(--ok-text); }
  .badge.warn { background: #fef3c7; color: #92400e; }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 24px;
    box-shadow: 0 4px 16px rgba(15, 23, 42, 0.05);
  }
  .alert {
    padding: 12px 14px;
    border-radius: 8px;
    margin-bottom: 18px;
    font-size: 0.9rem;
    background: var(--err-bg);
    color: var(--err-text);
    border: 1px solid #fecaca;
  }
  .dropzone {
    display: block;
    position: relative;
    border: 2px dashed #b9c8dc;
    border-radius: 10px;
    padding: 26px 18px;
    text-align: center;
    background: #f8fafc;
    cursor: pointer;
    transition: border-color 0.15s ease, background 0.15s ease;
    margin-bottom: 20px;
  }
  .dropzone:hover, .dropzone.dragover {
    border-color: var(--primary);
    background: #eff6ff;
  }
  .dropzone input[type="file"] {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    opacity: 0;
    cursor: pointer;
  }
  .drop-title { font-weight: 600; font-size: 0.96rem; color: var(--text); }
  .drop-sub { font-size: 0.82rem; color: var(--muted); margin-top: 4px; }
  .file-selected {
    margin-top: 8px;
    font-size: 0.84rem;
    font-weight: 600;
    color: var(--primary);
    word-break: break-all;
  }
  .grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
  @media (max-width: 560px) { .grid { grid-template-columns: 1fr; } }
  .field { margin-bottom: 14px; }
  .field.full { grid-column: 1 / -1; }
  .field label { display: block; font-size: 0.84rem; font-weight: 600; margin-bottom: 5px; }
  input[type="text"], input[type="email"] {
    width: 100%;
    padding: 9px 11px;
    border: 1px solid var(--border);
    border-radius: 8px;
    font-size: 0.92rem;
    color: var(--text);
    background: #fff;
    transition: border-color 0.15s ease, box-shadow 0.15s ease;
  }
  input[type="text"]:focus, input[type="email"]:focus {
    outline: none;
    border-color: var(--primary);
    box-shadow: 0 0 0 3px rgba(29, 78, 216, 0.12);
  }
  .btn {
    width: 100%;
    margin-top: 6px;
    padding: 12px 18px;
    border: none;
    border-radius: 9px;
    cursor: pointer;
    font-size: 0.96rem;
    font-weight: 600;
    background: var(--primary);
    color: #fff;
    transition: background 0.15s ease, opacity 0.15s ease;
  }
  .btn:hover { background: var(--primary-hover); }
  .btn:disabled { opacity: 0.65; cursor: wait; }
  .mode-switch {
    display: inline-flex;
    background: #e9eff7;
    padding: 4px;
    border-radius: 10px;
    margin-bottom: 18px;
    width: 100%;
  }
  .mode-btn {
    flex: 1;
    border: none;
    background: transparent;
    padding: 9px 14px;
    border-radius: 7px;
    font-size: 0.9rem;
    font-weight: 600;
    color: var(--muted);
    cursor: pointer;
    transition: background 0.15s ease, color 0.15s ease, box-shadow 0.15s ease;
  }
  .mode-btn.active {
    background: #fff;
    color: var(--primary);
    box-shadow: 0 1px 4px rgba(15, 23, 42, 0.08);
  }
  .panel { display: none; }
  .panel.active { display: block; }
  .verify-empty {
    margin-top: 16px;
    padding: 16px;
    border-radius: 9px;
    background: #fffbeb;
    border: 1px solid #fde68a;
    color: #92400e;
    font-size: 0.9rem;
  }
  .sig-result {
    margin-top: 16px;
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px;
    background: #f8fafc;
  }
  .sig-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 10px;
  }
  .sig-note {
    font-size: 0.84rem;
    color: var(--muted);
    margin: 0 0 10px;
  }
  .pill {
    display: inline-block;
    font-size: 0.74rem;
    font-weight: 600;
    padding: 3px 9px;
    border-radius: 999px;
  }
  .pill.ok { background: var(--ok-bg); color: var(--ok-text); }
  .pill.err { background: var(--err-bg); color: var(--err-text); }
  .pill.warn { background: #fef3c7; color: #92400e; }
  .pill.info { background: #eff6ff; color: #1d4ed8; }
  .meta-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.84rem;
    background: #fff;
    border-radius: 8px;
    overflow: hidden;
    border: 1px solid var(--border);
  }
  .meta-table th, .meta-table td {
    padding: 7px 10px;
    border-bottom: 1px solid #edf2f7;
    text-align: left;
    vertical-align: top;
    word-break: break-word;
  }
  .meta-table tr:last-child th, .meta-table tr:last-child td { border-bottom: none; }
  .meta-table th { width: 32%; color: var(--muted); font-weight: 600; background: #f9fbfd; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.78rem; }
  footer {
    margin-top: 14px;
    text-align: center;
    font-size: 0.78rem;
    color: var(--muted);
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Sign PDF</h1>
      <p>Fast cryptographic PDF signing for <?php echo h($site['domain']); ?></p>
    </div>
    <div class="badges">
      <span class="badge <?php echo $hasOpenSsl ? 'ok' : 'warn'; ?>">OpenSSL: <?php echo $hasOpenSsl ? 'Ready' : 'Missing'; ?></span>
      <span class="badge <?php echo $hasZlib ? 'ok' : 'warn'; ?>">zlib: <?php echo $hasZlib ? 'Ready' : 'Missing'; ?></span>
    </div>
  </header>

  <div class="card">
    <div class="mode-switch">
      <button type="button" class="mode-btn <?php echo $activeMode === 'sign' ? 'active' : ''; ?>" data-mode="sign">Sign PDF</button>
      <button type="button" class="mode-btn <?php echo $activeMode === 'verify' ? 'active' : ''; ?>" data-mode="verify">Verify Certificate</button>
    </div>

    <?php if ($errorMsg !== null): ?>
      <div class="alert"><?php echo h($errorMsg); ?></div>
    <?php endif; ?>

    <div class="panel <?php echo $activeMode === 'sign' ? 'active' : ''; ?>" id="panel-sign">
    <form method="post" enctype="multipart/form-data" id="signForm">
      <input type="hidden" name="csrf_token" value="<?php echo h($csrfToken); ?>">
      <input type="hidden" name="action" value="sign_pdf">

      <label class="dropzone" id="dropzone" for="pdf_file">
        <input type="file" id="pdf_file" name="pdf_file" accept="application/pdf,.pdf" required>
        <div class="drop-title">Click to select a PDF or drag &amp; drop it here</div>
        <div class="drop-sub">PDF 1.0–1.7 supported &middot; Max 20 MB</div>
        <div class="file-selected" id="fileLabel"></div>
      </label>

      <div class="grid">
        <div class="field full">
          <label for="org_name">Organization Name (optional)</label>
          <input type="text" id="org_name" name="org_name" value="<?php echo h($_POST['org_name'] ?? $defaultOrg); ?>">
        </div>
        <div class="field">
          <label for="meta_name">Signer Name</label>
          <input type="text" id="meta_name" name="meta_name" value="<?php echo h($_POST['meta_name'] ?? $defaultName); ?>">
        </div>
        <div class="field">
          <label for="meta_reason">Reason</label>
          <input type="text" id="meta_reason" name="meta_reason" value="<?php echo h($_POST['meta_reason'] ?? $defaultReason); ?>">
        </div>
        <div class="field">
          <label for="meta_location">Location</label>
          <input type="text" id="meta_location" name="meta_location" value="<?php echo h($_POST['meta_location'] ?? $defaultLocation); ?>">
        </div>
        <div class="field">
          <label for="meta_contact">Contact Info</label>
          <input type="email" id="meta_contact" name="meta_contact" value="<?php echo h($_POST['meta_contact'] ?? $defaultContact); ?>">
        </div>
      </div>

      <button type="submit" class="btn" id="submitBtn">Sign &amp; Download PDF</button>
    </form>
    </div>

    <div class="panel <?php echo $activeMode === 'verify' ? 'active' : ''; ?>" id="panel-verify">
      <form method="post" enctype="multipart/form-data" id="verifyForm">
        <input type="hidden" name="csrf_token" value="<?php echo h($csrfToken); ?>">
        <input type="hidden" name="action" value="verify_pdf">

        <label class="dropzone" id="verifyDropzone" for="verify_file">
          <input type="file" id="verify_file" name="verify_file" accept="application/pdf,.pdf" required>
          <div class="drop-title">Select a signed PDF to verify its certificate &amp; integrity</div>
          <div class="drop-sub">Checks PKCS#7 digest, ByteRange coverage &amp; X.509 certificate details</div>
          <div class="file-selected" id="verifyFileLabel"></div>
        </label>

        <button type="submit" class="btn" id="verifyBtn">Verify Digital Certificate</button>
      </form>

      <?php if (is_array($verifyResults)): ?>
        <?php if (empty($verifyResults)): ?>
          <div class="verify-empty">
            No digital signatures were found in <strong><?php echo h($verifyFileName); ?></strong>.
          </div>
        <?php else: ?>
          <?php foreach ($verifyResults as $sig): ?>
            <div class="sig-result">
              <div class="sig-head">
                <strong>Signature #<?php echo (int)$sig['index']; ?></strong>
                <div class="badges">
                  <?php if ($sig['integrity'] === 'valid'): ?>
                    <span class="pill ok">Signature Valid</span>
                  <?php elseif ($sig['integrity'] === 'invalid'): ?>
                    <span class="pill err">Signature Invalid</span>
                  <?php else: ?>
                    <span class="pill warn">Digest Unchecked</span>
                  <?php endif; ?>

                  <?php if ($sig['covers_full_file']): ?>
                    <span class="pill info">Full Document</span>
                  <?php else: ?>
                    <span class="pill warn">Updated After Signing</span>
                  <?php endif; ?>

                  <?php if ($sig['trusted_ca'] === true): ?>
                    <span class="pill ok">CA Trusted</span>
                  <?php elseif (!empty($sig['cert']) && $sig['cert']['self_issued']): ?>
                    <span class="pill warn">Self-Issued</span>
                  <?php elseif (!empty($sig['cert']) && !$sig['cert']['self_issued']): ?>
                    <span class="pill info">CA-Issued</span>
                  <?php endif; ?>
                </div>
              </div>

              <?php if ($sig['integrity_note'] !== ''): ?>
                <p class="sig-note"><?php echo h($sig['integrity_note']); ?></p>
              <?php endif; ?>

              <table class="meta-table">
                <tr><th>Signer Name</th><td><?php echo h($sig['name'] ?: '—'); ?></td></tr>
                <tr><th>Reason</th><td><?php echo h($sig['reason'] ?: '—'); ?></td></tr>
                <tr><th>Location</th><td><?php echo h($sig['location'] ?: '—'); ?></td></tr>
                <tr><th>Contact</th><td><?php echo h($sig['contact'] ?: '—'); ?></td></tr>
                <tr><th>Signing Date</th><td><?php echo h($sig['date'] ?: '—'); ?></td></tr>
                <tr><th>Format</th><td class="mono"><?php echo h($sig['sub_filter']); ?></td></tr>
                <?php if (!empty($sig['cert'])): $c = $sig['cert']; ?>
                  <tr>
                    <th>Certificate Subject</th>
                    <td>
                      <?php echo h(implode(', ', array_filter([$c['subject_cn'], $c['subject_o'], $c['subject_l'], $c['subject_c']]))); ?>
                      <?php if ($c['email'] !== ''): ?> &lt;<?php echo h($c['email']); ?>&gt;<?php endif; ?>
                    </td>
                  </tr>
                  <tr>
                    <th>Certificate Issuer</th>
                    <td><?php echo h(implode(', ', array_filter([$c['issuer_cn'], $c['issuer_o']])) ?: '—'); ?></td>
                  </tr>
                  <tr>
                    <th>Validity Period</th>
                    <td>
                      <?php echo h($c['valid_from'] . ' to ' . $c['valid_to']); ?>
                      <?php if ($c['time_status'] === 'valid'): ?>
                        <span class="pill ok" style="margin-left:6px">Active</span>
                      <?php elseif ($c['time_status'] === 'expired'): ?>
                        <span class="pill err" style="margin-left:6px">Expired</span>
                      <?php else: ?>
                        <span class="pill warn" style="margin-left:6px">Not Yet Valid</span>
                      <?php endif; ?>
                    </td>
                  </tr>
                  <tr><th>Serial Number</th><td class="mono"><?php echo h($c['serial'] !== '' ? $c['serial'] : '—'); ?></td></tr>
                  <?php if ($c['sig_algo'] !== ''): ?>
                    <tr><th>Algorithm</th><td class="mono"><?php echo h($c['sig_algo']); ?></td></tr>
                  <?php endif; ?>
                  <?php if ($c['fingerprint'] !== ''): ?>
                    <tr><th>SHA-256 Fingerprint</th><td class="mono"><?php echo h($c['fingerprint']); ?></td></tr>
                  <?php endif; ?>
                <?php endif; ?>
              </table>
            </div>
          <?php endforeach; ?>
        <?php endif; ?>
      <?php endif; ?>
    </div>
  </div>

  <footer>
    Files are processed in memory and deleted immediately after signing.
  </footer>
</div>

<script>
(function () {
  const input = document.getElementById('pdf_file');
  const zone = document.getElementById('dropzone');
  const label = document.getElementById('fileLabel');
  const form = document.getElementById('signForm');
  const btn = document.getElementById('submitBtn');

  function formatSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function updateFile() {
    if (input.files && input.files.length > 0) {
      const f = input.files[0];
      label.textContent = f.name + ' (' + formatSize(f.size) + ')';
    } else {
      label.textContent = '';
    }
  }

  input.addEventListener('change', updateFile);
  ['dragenter', 'dragover'].forEach(ev => {
    zone.addEventListener(ev, () => zone.classList.add('dragover'));
  });
  ['dragleave', 'drop'].forEach(ev => {
    zone.addEventListener(ev, () => zone.classList.remove('dragover'));
  });

  form.addEventListener('submit', () => {
    btn.disabled = true;
    btn.textContent = 'Signing PDF…';
    setTimeout(() => {
      btn.disabled = false;
      btn.textContent = 'Sign & Download PDF';
    }, 3500);
  });

  // Mode toggle
  document.querySelectorAll('.mode-btn').forEach(b => {
    b.addEventListener('click', () => {
      document.querySelectorAll('.mode-btn').forEach(x => x.classList.remove('active'));
      document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
      b.classList.add('active');
      document.getElementById('panel-' + b.dataset.mode).classList.add('active');
    });
  });

  // Verify dropzone & submit state
  const vInput = document.getElementById('verify_file');
  const vZone = document.getElementById('verifyDropzone');
  const vLabel = document.getElementById('verifyFileLabel');
  const vForm = document.getElementById('verifyForm');
  const vBtn = document.getElementById('verifyBtn');

  vInput.addEventListener('change', () => {
    if (vInput.files && vInput.files.length > 0) {
      const f = vInput.files[0];
      vLabel.textContent = f.name + ' (' + formatSize(f.size) + ')';
    } else {
      vLabel.textContent = '';
    }
  });
  ['dragenter', 'dragover'].forEach(ev => vZone.addEventListener(ev, () => vZone.classList.add('dragover')));
  ['dragleave', 'drop'].forEach(ev => vZone.addEventListener(ev, () => vZone.classList.remove('dragover')));
  vForm.addEventListener('submit', () => {
    vBtn.disabled = true;
    vBtn.textContent = 'Verifying…';
  });
})();
</script>
</body>
</html>
