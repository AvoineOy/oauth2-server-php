<?php

namespace OAuth2\ClientAssertionType;

use OAuth2\GrantType\AuthorizationCode;
use OAuth2\GrantType\ClientCredentials;
use OAuth2\Request\TestRequest;
use OAuth2\Response;
use OAuth2\Server;
use OAuth2\Storage\Memory;
use PHPUnit\Framework\TestCase;

class HttpBasicTest extends TestCase
{
    public function testBooleanTrueSecretIsRejectedWithoutConsultingStorage()
    {
        $storage = $this->getLooseStorage();
        // precondition: the storage compares secrets loosely, like Pdo::checkClientCredentials()
        $this->assertTrue($storage->checkClientCredentials('Confidential Client', true));
        $storage->checkClientCredentialsCalls = array();

        $httpBasic = new HttpBasic($storage);
        $request = TestRequest::createPost(array(
            'client_id' => 'Confidential Client',
            'client_secret' => true,
        ));

        $this->assertFalse($httpBasic->validateRequest($request, $response = new Response()));
        $this->assertEquals(400, $response->getStatusCode());
        $this->assertEquals('invalid_client', $response->getParameter('error'));
        $this->assertSame(array(), $storage->checkClientCredentialsCalls);
    }

    public function testBooleanTrueClientIdWithoutSecretIsRejected()
    {
        // Memory resolves the client id `true` to the client "1", made public here
        $storage = $this->getLooseStorage();
        $storage->clientCredentials['1'] = array();
        $httpBasic = new HttpBasic($storage);
        $request = TestRequest::createPost(array(
            'client_id' => true,
        ));

        $this->assertFalse($httpBasic->validateRequest($request, $response = new Response()));
        $this->assertEquals(400, $response->getStatusCode());
        $this->assertEquals('invalid_client', $response->getParameter('error'));
        $this->assertSame(array(), $storage->isPublicClientCalls);
    }

    public function testBooleanTrueClientIdWithSecretIsRejected()
    {
        $storage = $this->getLooseStorage();
        $httpBasic = new HttpBasic($storage);
        $request = TestRequest::createPost(array(
            'client_id' => true,
            'client_secret' => 'one-secret',
        ));

        $this->assertFalse($httpBasic->validateRequest($request, $response = new Response()));
        $this->assertEquals(400, $response->getStatusCode());
        $this->assertEquals('invalid_client', $response->getParameter('error'));
        $this->assertSame(array(), $storage->checkClientCredentialsCalls);
    }

    public function testBooleanFalseClientIdIsRejected()
    {
        // Memory resolves the client id `false` to the client "0", made public here
        $storage = $this->getLooseStorage();
        $storage->clientCredentials['0'] = array();
        $httpBasic = new HttpBasic($storage);
        $request = TestRequest::createPost(array(
            'client_id' => false,
        ));

        $this->assertFalse($httpBasic->validateRequest($request, $response = new Response()));
        $this->assertEquals('invalid_client', $response->getParameter('error'));
        $this->assertSame(array(), $storage->isPublicClientCalls);
    }

    public function testNumericSecretMatchingNumericStoredSecretStillAuthenticates()
    {
        $storage = $this->getLooseStorage();
        $httpBasic = new HttpBasic($storage);
        $request = TestRequest::createPost(array(
            'client_id' => 'Numeric Secret Client',
            'client_secret' => 123456,
        ));

        $this->assertTrue($httpBasic->validateRequest($request, new Response()));
        $this->assertEquals('Numeric Secret Client', $httpBasic->getClientId());
    }

    public function testStringSecretStillAuthenticates()
    {
        $storage = $this->getLooseStorage();
        $httpBasic = new HttpBasic($storage);

        $request = TestRequest::createPost(array(
            'client_id' => 'Confidential Client',
            'client_secret' => 'made-up-secret',
        ));
        $this->assertTrue($httpBasic->validateRequest($request, new Response()));
        $this->assertEquals('Confidential Client', $httpBasic->getClientId());

        $request = TestRequest::createPost(array(
            'client_id' => 'Confidential Client',
            'client_secret' => 'wrong-secret',
        ));
        $this->assertFalse($httpBasic->validateRequest($request, $response = new Response()));
        $this->assertEquals('invalid_client', $response->getParameter('error'));
    }

    public function testBooleanFalseSecretIsStillTreatedAsPublicClient()
    {
        $storage = $this->getLooseStorage();
        $httpBasic = new HttpBasic($storage);
        $request = TestRequest::createPost(array(
            'client_id' => 'Public Client',
            'client_secret' => false,
        ));

        $this->assertTrue($httpBasic->validateRequest($request, new Response()));
        $this->assertEquals('Public Client', $httpBasic->getClientId());
    }

    public function testClientCredentialsGrantRejectsBooleanTrueSecret()
    {
        $storage = $this->getLooseStorage();
        $server = new Server($storage);
        $server->addGrantType(new ClientCredentials($storage));

        $request = TestRequest::createPost(array(
            'grant_type' => 'client_credentials',
            'client_id' => 'Confidential Client',
            'client_secret' => true,
        ));
        $server->handleTokenRequest($request, $response = new Response());

        $this->assertEquals(400, $response->getStatusCode());
        $this->assertEquals('invalid_client', $response->getParameter('error'));
        $this->assertNull($response->getParameter('access_token'));
        $this->assertSame(array(), $storage->accessTokens);
    }

    public function testAuthorizationCodeGrantRejectsBooleanTrueClientId()
    {
        $storage = $this->getLooseStorage();
        $storage->setAuthorizationCode('stolen-code', 'Confidential Client', 'victim-user', null, time() + 60);
        $server = new Server($storage);
        $server->addGrantType(new AuthorizationCode($storage));

        // `true` resolves to client "1", whose secret the attacker knows; the code
        // was issued to "Confidential Client", and "Confidential Client" == true
        $request = TestRequest::createPost(array(
            'grant_type' => 'authorization_code',
            'code' => 'stolen-code',
            'client_id' => true,
            'client_secret' => 'one-secret',
        ));
        $server->handleTokenRequest($request, $response = new Response());

        $this->assertEquals(400, $response->getStatusCode());
        $this->assertEquals('invalid_client', $response->getParameter('error'));
        $this->assertNull($response->getParameter('access_token'));
        $this->assertNotFalse($storage->getAuthorizationCode('stolen-code'));
    }

    private function getLooseStorage()
    {
        return new class(array(
            'client_credentials' => array(
                'Confidential Client' => array('client_secret' => 'made-up-secret'),
                'Numeric Secret Client' => array('client_secret' => '123456'),
                'Public Client' => array(),
                '1' => array('client_secret' => 'one-secret'),
            ),
        )) extends Memory {
            public $checkClientCredentialsCalls = array();
            public $isPublicClientCalls = array();

            public function checkClientCredentials($client_id, $client_secret = null)
            {
                $this->checkClientCredentialsCalls[] = array($client_id, $client_secret);

                // same loose comparison as Pdo::checkClientCredentials()
                return isset($this->clientCredentials[$client_id]['client_secret']) && $this->clientCredentials[$client_id]['client_secret'] == $client_secret;
            }

            public function isPublicClient($client_id)
            {
                $this->isPublicClientCalls[] = $client_id;

                return parent::isPublicClient($client_id);
            }
        };
    }
}
