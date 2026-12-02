<?php

namespace SimpleJWT;

use SimpleJWT\InvalidTokenException;
use SimpleJWT\Crypt\AlgorithmFactory;
use PHPUnit\Framework\TestCase;

// Override time() in current namespace for testing
function time() {
    return 1300000000;
}

class JWTTest extends TestCase {

    protected $multi_token = '{
      "payload":
       "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
      "signatures":[
       {"protected":"eyJhbGciOiJSUzI1NiJ9",
        "header":
         {"kid":"2010-12-29"},
        "signature":
         "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"},
       {"protected":"eyJhbGciOiJFUzI1NiJ9",
        "header":
         {"kid":"e9bc097a-ce51-4036-9562-d2ade882db0d"},
        "signature":
         "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"}]
     }';

    protected function getJWTClaims() {
        return [
            "iss" => "joe",
            "exp" => 1300819380,
            "http://example.com/is_root" => true
        ];
    }

    protected function getPrivateKeySet() {
        $set = new Keys\KeySet();

        $set->add(new Keys\SymmetricKey([
            "kty" => "oct",
            "k" => "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow",
            "kid" => "hmac"
        ], 'php'));

        $set->add(new Keys\RSAKey([
            "kty" => "RSA",
            "n" => "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
            "e" => "AQAB",
            "d" => "Eq5xpGnNCivDflJsRQBXHx1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO97IjlA7_GQ5sLKMgvfTeXZx9SE-7YwVol2NXOoAJe46sui395IW_GO-pWJ1O0BkTGoVEn2bKVRUCgu-GjBVaYLU6f3l9kJfFNS3E0QbVdxzubSu3Mkqzjkn439X0M_V51gfpRLI9JYanrC4D4qAdGcopV_0ZHHzQlBjudU2QvXt4ehNYTCBr6XCLQUShb1juUO1ZdiYoFaFQT5Tw8bGUl_x_jTj3ccPDVZFD9pIuhLhBOneufuBiB4cS98l2SR_RQyGWSeWjnczT0QU91p1DhOVRuOopznQ",
            "p" => "4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdiYrqBdss1l58BQ3KhooKeQTa9AB0Hw_Py5PJdTJNPY8cQn7ouZ2KKDcmnPGBY5t7yLc1QlQ5xHdwW1VhvKn-nXqhJTBgIPgtldC-KDV5z-y2XDwGUc",
            "q" => "uQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYsp1ZSe7zFYHj7C6ul7TjeLQeZD_YwD66t62wDmpe_HlB-TnBA-njbglfIsRLtXlnDzQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdc",
            "dp" => "BwKfV3Akq5_MFZDFZCnW-wzl-CCo83WoZvnLQwCTeDv8uzluRSnm71I3QCLdhrqE2e9YkxvuxdBfpT_PI7Yz-FOKnu1R6HsJeDCjn12Sk3vmAktV2zb34MCdy7cpdTh_YVr7tss2u6vneTwrA86rZtu5Mbr1C1XsmvkxHQAdYo0",
            "dq" => "h_96-mK1R_7glhsum81dZxjTnYynPbZpHziZjeeHcXYsXaaMwkOlODsWa7I9xXDoRwbKgB719rrmI2oKr6N3Do9U0ajaHF-NKJnwgjMd2w9cjz3_-kyNlxAr2v4IKhGNpmM5iIgOS1VZnOZ68m6_pbLBSp3nssTdlqvd0tIiTHU",
            "qi" => "IYd7DHOhrWvxkwPQsRM2tOgrjbcrfvtQJipd-DlcxyVuuM9sQLdgjVk2oy26F0EmpScGLq2MowX7fhd_QJQ3ydy5cY7YIBi87w93IKLEdfnbJtoOPLUW0ITrJReOgo1cq9SbsxYawBgfp_gh6A5603k2-ZQwVK0JKSHuLFkuQ3U",
            "kid" => "2010-12-29"
        ], 'php'));

        $set->add(new Keys\ECKey([
            "kty" => "EC",
            "crv" => "P-256",
            "x" => "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y" => "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
            "d" => "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI",
            "kid" => "e9bc097a-ce51-4036-9562-d2ade882db0d"
        ], 'php'));

        $set->add(new Keys\ECKey([
            "kty" => "EC",
            "crv" => "secp256k1",
            "x" => "QGVPYUfFqCwBeaapsTbrtQZFU5h0EXBO8iEzH3pUz-c",
            "y" => "3BZVYSHcdZMkWtnnenhAiCXdWJyVGEMKMECIdzVD11U",
            "d" => "jA_zoAn0BhF0M7x8A3zZtWuFXI9U-A1jAGXjTKHsMkY",
            "kid" => "secp256k1"
        ], 'php'));

        return $set;
    }

    protected function getPublicKeySet() {
        $private = $this->getPrivateKeySet();
        $set = new Keys\KeySet();

        foreach ($private->getKeys() as $key) {
            if ($key instanceof Keys\SymmetricKey) {
                $set->add($key);
            } else {
                $set->add($key->getPublicKey());
            }
        }

        return $set;
    }

    function testGenerateHMAC() {
        $set = $this->getPrivateKeySet();
        $claims = $this->getJWTClaims();
        $jwt = new JWT(['typ' => 'JWT', 'alg' => 'HS256'], $claims);
        $token = $jwt->encode($set, null, false);
        $this->assertEquals('eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6XC9cL2V4YW1wbGUuY29tXC9pc19yb290Ijp0cnVlfQ.0stp4GfJhgUSjqUtkZ1Hfmt1bvPKiHSzojeTw3sr7R8', $token);

        $token_json = json_decode($jwt->encode($set, null, false, null, JWT::JSON_FORMAT), true);
        $this->assertEquals('eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9', $token_json['protected']);
        $this->assertEquals('eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6XC9cL2V4YW1wbGUuY29tXC9pc19yb290Ijp0cnVlfQ', $token_json['payload']);
        $this->assertEquals('0stp4GfJhgUSjqUtkZ1Hfmt1bvPKiHSzojeTw3sr7R8', $token_json['signature']);
    }

    function testGenerateRSA() {
        $set = $this->getPrivateKeySet();
        $claims = $this->getJWTClaims();
        $jwt = new JWT(['alg' => 'RS256'], $claims);
        $token = $jwt->encode($set, null, false);
        $this->assertEquals('eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6XC9cL2V4YW1wbGUuY29tXC9pc19yb290Ijp0cnVlfQ.WLAkxL55suP-DBGVRHnJk-gT3-U_lVwUeINTxPx42MnneO4Q8Hv1A4331-BLHzSB3bRvoGtHv-IdMykYqGPi8PkdXGuBqJIkL9_HNb2YHtS_ALL2xYSUdHntxPcMr_2HHmVsePhYESlLpfW4wR2CKHXn13gQCjbZTXFwGyvuj_BH5ozpK0JdlttGQ7EL3Uetjv2143F-lI5w_Ttw4Ob4M8jsu7-K63MvqZvWexq3oBzmH4soLTSu84I63ZoyS7mxYvMxvCgV5Is8TGsY81pmyXMeMGb1GodaLrULnc5alz96fDekZYFT8mfuRVZP6Kmsu6MqsszPILY4YuWq6bSkXg', $token);
    }

    function testGenerateEC() {
        $set = $this->getPrivateKeySet();
        $claims = $this->getJWTClaims();
        $jwt = new JWT(['alg' => 'ES256'], $claims);
        $token = $jwt->encode($set, 'e9bc097a-ce51-4036-9562-d2ade882db0d', false);

        // Note that ECDSA generates a different signature every time, as a random
        // number is used as part of the algorithm.
        $set2 = $this->getPublicKeySet();
        $jwt2 = JWT::decode($token, $set2, 'ES256', 'e9bc097a-ce51-4036-9562-d2ade882db0d');
        $this->assertTrue($jwt2->getClaim('http://example.com/is_root'));
    }

    function testGenerateEC_secp256k1() {
        $algs = Crypt\AlgorithmFactory::getSupportedAlgs('sig');
        if (!in_array('ES256K', $algs)) {
            $this->markTestSkipped('ES256K algorithm not available');
            return;
        }

        $set = $this->getPrivateKeySet();
        $claims = $this->getJWTClaims();
        $jwt = new JWT(['alg' => 'ES256K'], $claims);
        $token = $jwt->encode($set, 'secp256k1', false);

        // Note that ECDSA generates a different signature every time, as a random
        // number is used as part of the algorithm.
        $set2 = $this->getPublicKeySet();
        $jwt2 = JWT::decode($token, $set2, 'ES256K', 'secp256k1');
        $this->assertTrue($jwt2->getClaim('http://example.com/is_root'));
    }

    function testDeserialiseCompact() {
        $token = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
        $result = JWT::deserialise($token);

        $this->assertEquals('HS256', $result['signatures'][0]['headers']['alg']);
        $this->assertTrue($result['claims']['http://example.com/is_root']);
        $this->assertEquals('eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ', $result['signatures'][0]['signing_input']);
        $this->assertEquals('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk', $result['signatures'][0]['signature']);
    }

    function testDeserialiseJSONFlat() {
        $token = '{"payload":"eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ","protected":"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9","signature":"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}';
        $result = JWT::deserialise($token, JWT::JSON_FORMAT);

        $this->assertEquals('HS256', $result['signatures'][0]['headers']['alg']);
        $this->assertTrue($result['claims']['http://example.com/is_root']);
        $this->assertEquals('eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ', $result['signatures'][0]['signing_input']);
        $this->assertEquals('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk', $result['signatures'][0]['signature']);
    }

    function testDeserialiseInvalidJSON() {
        $token = '{"payload":"eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ","protected":"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9","signature":"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",}';
        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionCode(InvalidTokenException::TOKEN_PARSE_ERROR);
        $result = JWT::deserialise($token, JWT::JSON_FORMAT);
    }

    function testDeserialiseMulti() {
        $result = JWT::deserialise($this->multi_token);
        
        $this->assertTrue($result['claims']['http://example.com/is_root']);
        $this->assertEquals(2, count($result['signatures']));
    }

    function testVerifyHMAC() {
        $set = $this->getPublicKeySet();
        $token = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
        $jwt = JWT::decode($token, $set, 'HS256');
        $this->assertTrue($jwt->getClaim('http://example.com/is_root'));
    }

    function testVerifyRSA() {
        $set = $this->getPublicKeySet();
        $token = 'eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw';
        $jwt = JWT::decode($token, $set, 'RS256');
        $this->assertTrue($jwt->getClaim('http://example.com/is_root'));
    }

    function testVerifyEC() {
        $set = $this->getPublicKeySet();
        $token = 'eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q';
        $jwt = JWT::decode($token, $set, 'ES256', 'e9bc097a-ce51-4036-9562-d2ade882db0d');
        $this->assertTrue($jwt->getClaim('http://example.com/is_root'));
    }

    function testVerifyMulti() {
        $public_key = $this->getPublicKeySet()->getById('e9bc097a-ce51-4036-9562-d2ade882db0d');
        $set = new Keys\KeySet();
        $set->add($public_key);
        $jwt = JWT::decode($this->multi_token, $set, 'ES256');
        $this->assertTrue($jwt->getClaim('http://example.com/is_root'));
    }

    function testSkipValidation() {
        $set = $this->getPrivateKeySet();
        $claims = $this->getJWTClaims();
        $claims['exp'] = 1;
        $jwt = new JWT(['typ' => 'JWT', 'alg' => 'HS256'], $claims);
        $token = $jwt->encode($set, null, false);

        $set2 = $this->getPublicKeySet();
        $jwt2 = JWT::decode($token, $set2, 'HS256', null, ['exp']);
        $this->assertTrue($jwt2->getClaim('http://example.com/is_root'));
    }

    function testTokenHash() {
        $token = 'eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q';
        $token_hash = JWT::tokenHash($token);
        $this->assertEquals('RjS03KyiSWS85I4iFG-24w', $token_hash);
    }

    function testNoneDefault() {
        $this->expectException('\UnexpectedValueException');

        $set = new Keys\KeySet();
        $token = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ';
        $jwt = JWT::decode($token, $set, 'none');
    }

    function testNoneWithAdd() {
        $set = new Keys\KeySet();
        $token = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ';
        AlgorithmFactory::addNoneAlg();
        $jwt = JWT::decode($token, $set, 'none');
        $this->assertTrue($jwt->getClaim('http://example.com/is_root'));
    }

    function testNoneWithRemove() {
        $this->expectException('\UnexpectedValueException');

        $set = new Keys\KeySet();
        $token = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ';
        AlgorithmFactory::addNoneAlg();
        AlgorithmFactory::removeNoneAlg();
        $jwt = JWT::decode($token, $set, 'none');
        $this->assertTrue($jwt->getClaim('http://example.com/is_root'));
    }

    function testAlgFailure() {
        $this->expectException('SimpleJWT\InvalidTokenException');

        $set = $this->getPublicKeySet();
        $token = 'eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q';
        $jwt = JWT::decode($token, $set, 'RS256'); // Error - should be ES256
    }

    function testSignatureFailure() {
        $this->expectException('SimpleJWT\InvalidTokenException');
        
        $set = $this->getPublicKeySet();
        $token = 'eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6XC9cL2V4YW1wbGUuY29tXC9pc19yb290Ijp0cnVlfQ.NrP7T3zsezqVjBPI35nJBtIQeoOrsT7Rib5NdaOzpgM';
        $jwt = JWT::decode($token, $set, 'HS256');
    }

    function testMissingSignature() {
        $this->expectException('SimpleJWT\InvalidTokenException');
        
        $set = $this->getPublicKeySet();
        $token = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ';
        $jwt = JWT::decode($token, $set, 'HS256');
    }

    function testTimeFailureExp() {
        $this->expectException('SimpleJWT\InvalidTokenException');
        $this->expectExceptionCode(InvalidTokenException::TOO_LATE_ERROR);
        
        $set = $this->getPrivateKeySet();
        $claims = $this->getJWTClaims();
        $claims['exp'] = 1;
        $jwt = new JWT(['typ' => 'JWT', 'alg' => 'HS256'], $claims);
        $token = $jwt->encode($set, null, false);

        $set2 = $this->getPublicKeySet();
        $jwt2 = JWT::decode($token, $set2, 'HS256');
    }

    function testTimeFailureNbf() {
        $this->expectException('SimpleJWT\InvalidTokenException');
        $this->expectExceptionCode(InvalidTokenException::TOO_EARLY_ERROR);
        
        $set = $this->getPrivateKeySet();
        $claims = $this->getJWTClaims();
        $claims['nbf'] = 1400000000;
        $jwt = new JWT(['typ' => 'JWT', 'alg' => 'HS256'], $claims);
        $token = $jwt->encode($set, null, false);

        $set2 = $this->getPublicKeySet();
        $jwt2 = JWT::decode($token, $set2, 'HS256');
    }

    function testTimeFailureExceptionDetails() {
        $expiry = 1;

        $set = $this->getPrivateKeySet();
        $claims = $this->getJWTClaims();
        $claims['exp'] = $expiry;
        $jwt = new JWT(['typ' => 'JWT', 'alg' => 'HS256'], $claims);
        $token = $jwt->encode($set, null, false);

        $set2 = $this->getPublicKeySet();
        try {
            $jwt2 = JWT::decode($token, $set2, 'HS256');
        } catch (InvalidTokenException $e) {
            $this->assertEquals($expiry, $e->getTime());
        }
    }

    function testCrit() {
        $this->expectException('SimpleJWT\InvalidTokenException');
        $this->expectExceptionCode(InvalidTokenException::UNSUPPORTED_ERROR);

        $set = $this->getPublicKeySet();
        $token = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiIsImNyaXQiOlsieC11bmtub3duLWNyaXRpY2FsIl0sIngtdW5rbm93bi1jcml0aWNhbCI6dHJ1ZX0.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODB9.lLajjIbnhRpthOPhbJTaxoQ8JHYSAwSUl1Vxc4eQcIU';
        $jwt = JWT::decode($token, $set, 'HS256');
        $this->assertTrue($jwt->getClaim('iss'));
    }

    function testMissingAlg() {
        $this->expectException('SimpleJWT\InvalidTokenException');
        $this->expectExceptionCode(InvalidTokenException::TOKEN_PARSE_ERROR);

        $set = $this->getPublicKeySet();
        $token = 'eyJ0eXAiOiAiSldUIn0.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODB9.lLajjIbnhRpthOPhbJTaxoQ8JHYSAwSUl1Vxc4eQcIU';
        $jwt = JWT::decode($token, $set, 'HS256');
        $this->assertTrue($jwt->getClaim('iss'));
    }

    function testInvalidToken() {
        $this->expectException('SimpleJWT\InvalidTokenException');

        $invalid_token = '12345';
        $result = JWT::deserialise($invalid_token);
    }

    function testMultiNoVerifiableSignature() {
        $this->expectException('SimpleJWT\InvalidTokenException');
        $this->expectExceptionCode(InvalidTokenException::SIGNATURE_VERIFICATION_ERROR);

        $set = new Keys\KeySet();
        $jwt = JWT::decode($this->multi_token, $set, 'ES256');
        $this->assertTrue($jwt->getClaim('http://example.com/is_root'));
    }

    function testMultiOverlapHeaders() {
        $this->expectException('SimpleJWT\InvalidTokenException');
        $this->expectExceptionCode(InvalidTokenException::TOKEN_PARSE_ERROR);

        // The "alg" unprotected header also appears in the protected header
        $invalid_token = '{
      "payload":
       "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
      "signatures":[
       {"protected":"eyJhbGciOiJSUzI1NiJ9",
        "header":
         {"kid":"2010-12-29", "alg":"ES256"},
        "signature":
         "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"},
       {"protected":"eyJhbGciOiJFUzI1NiJ9",
        "header":
         {"kid":"e9bc097a-ce51-4036-9562-d2ade882db0d"},
        "signature":
         "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"}]
     }';

        $result = JWT::deserialise($invalid_token);
    }

    function testCritInUnprotected() {
        $this->expectException('SimpleJWT\InvalidTokenException');
        $this->expectExceptionCode(InvalidTokenException::TOKEN_PARSE_ERROR);

        $invalid_token = '{
      "payload":
       "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
      "signatures":[
       {"protected":"eyJhbGciOiJFUzI1NiJ9",
        "header":
         {"kid":"e9bc097a-ce51-4036-9562-d2ade882db0d", "crit":["kid"]},
        "signature":
         "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"}]
     }';

        $result = JWT::deserialise($invalid_token);
    }

    function testHeaderNotObject() {
        $this->expectException('SimpleJWT\InvalidTokenException');
        $this->expectExceptionCode(InvalidTokenException::TOKEN_PARSE_ERROR);

        // The "header" member is not a JSON object
        $invalid_token = '{
      "payload":
       "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
      "protected":"eyJhbGciOiJFUzI1NiJ9",
      "header": "x",
      "signature":
       "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
     }';

        $result = JWT::deserialise($invalid_token);
    }
}
?>
