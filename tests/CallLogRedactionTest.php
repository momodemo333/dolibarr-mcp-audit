<?php

declare(strict_types=1);

namespace DolibarrMcpAudit\Tests;

use DolibarrMcpAudit\CallLog;
use PHPUnit\Framework\TestCase;

require_once dirname(__DIR__) . '/src/CallLog.php';

class CallLogRedactionTest extends TestCase
{
    public function testPasswordInsideJsonDataStringIsMasked(): void
    {
        $out = CallLog::redactArguments([
            'resource' => 'users',
            'data' => '{"login":"jdoe","pass":"Hunter2!","api_key":"abc","note":"ok"}',
        ]);
        $this->assertSame('users', $out['resource']);
        $data = json_decode($out['data'], true);
        $this->assertSame('jdoe', $data['login']);
        $this->assertSame('***', $data['pass']);
        $this->assertSame('***', $data['api_key']);
        $this->assertSame('ok', $data['note']);
        $this->assertStringNotContainsString('Hunter2', json_encode($out));
    }

    public function testSecretFamiliesAndNestedArraysAreMasked(): void
    {
        $out = CallLog::redactArguments([
            'MAIN_MAIL_SMTPS_PW' => 'x',
            'smtp_password' => 'x',
            'accessToken' => 'x',
            'client-secret' => 'x',
            'nested' => ['deep' => ['webservices_key' => 'x', 'town' => 'Liège']],
            'id' => 12,
        ]);
        $this->assertSame('***', $out['smtp_password']);
        $this->assertSame('***', $out['accessToken']);
        $this->assertSame('***', $out['client-secret']);
        $this->assertSame('***', $out['nested']['deep']['webservices_key']);
        $this->assertSame('Liège', $out['nested']['deep']['town']);
        $this->assertSame(12, $out['id']);
    }

    public function testFileContentKeepsOnlyItsSize(): void
    {
        $out = CallLog::redactArguments(['filename' => 'a.pdf', 'filecontent' => str_repeat('A', 5000)]);
        $this->assertSame('a.pdf', $out['filename']);
        $this->assertSame('[5000 bytes]', $out['filecontent']);
    }

    public function testSqlQueryIsKeptForTheAuditTrail(): void
    {
        $out = CallLog::redactArguments(['sql' => "SELECT nom FROM llx_societe WHERE nom = 'x'"]);
        $this->assertSame("SELECT nom FROM llx_societe WHERE nom = 'x'", $out['sql']);
    }
}
