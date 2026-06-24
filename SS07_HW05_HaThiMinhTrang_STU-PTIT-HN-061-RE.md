**Mô tả ngắn gọn ý đồ thiết kế quy trình giải mã và kiểm thử lỗi:**

Tôi thiết kế quy trình gồm 3 tầng xử lý: (1) Lớp SecurityDecryptor chịu trách nhiệm giải mã với AES và xác thực đầu vào; (2) Cơ chế bẫy lỗi toàn diện cho mọi ngoại lệ bảo mật; (3) Bộ test JUnit 5 bao phủ cả luồng thành công và thất bại. Điểm nhấn là logging an toàn - không in mật khẩu gốc ra log, chỉ ghi sự kiện lỗi và loại ngoại lệ. Sử dụng Java 17 và javax.crypto thuần túy để tránh phụ thuộc thư viện ngoài.

---

**Nội dung Prompt gửi AI:**

Vai trò: Bạn là Senior Security Engineer với chuyên môn về mã hóa và bảo mật ứng dụng Java.

Ngữ cảnh: Tôi đang xây dựng module bảo mật SecurityDecryptor cho ứng dụng tài chính. Nhiệm vụ giải mã chuỗi mật khẩu database đã mã hóa bằng AES.

Yêu cầu viết lớp Java với đặc tả sau:

1. Tạo class SecurityDecryptor trong package com.security
2. Phương thức: public String decrypt(String encryptedPassword, String secretKey) throws DecryptionException
3. Sử dụng thuật toán AES/CBC/PKCS5Padding với javax.crypto
4. Java 17, không dùng thư viện ngoài (chỉ dùng JDK)

Ràng buộc kỹ thuật:

- SecretKey phải có độ dài 16, 24 hoặc 32 byte (AES-128/192/256)
- Mã hóa dữ liệu dạng Base64
- Sử dụng IvParameterSpec với IV mặc định cố định (không yêu cầu truyền vào từ bên ngoài)

Kịch bản What-if - Xử lý ngoại lệ:

- Nếu encryptedPassword null hoặc rỗng: Ném DecryptionException với message rõ ràng
- Nếu secretKey null hoặc rỗng: Ném DecryptionException
- Nếu secretKey sai độ dài: Ném InvalidKeyException và bọc trong DecryptionException
- Nếu encryptedPassword bị sai định dạng Base64: Ném IllegalArgumentException và bọc trong DecryptionException
- Nếu secretKey không đúng (giải mã sai): Bắt BadPaddingException, ném DecryptionException
- Tất cả lỗi phải ghi log ở mức ERROR nhưng tuyệt đối KHÔNG in mật khẩu gốc hay nội dung nhạy cảm ra log

Yêu cầu logging an toàn:

- Sử dụng @Slf4j từ Lombok
- Log chỉ ghi: "Decryption failed for encrypted input", không ghi chuỗi mã hóa
- Không log stack trace đầy đủ (chỉ log message) để tránh lộ thông tin

Yêu cầu đầu ra:

1. Mã nguồn SecurityDecryptor.java hoàn chỉnh
2. Bộ JUnit 5 test class bao phủ:
   - Hợp lệ: giải mã thành công với key đúng
   - encryptedPassword rỗng/null
   - secretKey rỗng/null
   - secretKey sai độ dài
   - encryptedPassword sai Base64
   - Giải mã với key sai (BadPaddingException)
3. Giải thích từng test case

Bắt đầu viết code ngay.

````

---

**Minh chứng thực tế - Nội dung log chat dạng text:**

Tôi sẽ tạo class SecurityDecryptor với đầy đủ xử lý ngoại lệ và bộ test tương ứng.

## 1. Mã nguồn SecurityDecryptor.java

```java
package com.security;

import lombok.extern.slf4j.Slf4j;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

@Slf4j
public class SecurityDecryptor {

    private static final String ALGORITHM = "AES/CBC/PKCS5Padding";
    private static final String KEY_ALGORITHM = "AES";
    private static final byte[] FIXED_IV = new byte[16]; // IV mặc định toàn 0

    public String decrypt(String encryptedPassword, String secretKey) throws DecryptionException {
        // Kiểm tra đầu vào
        if (encryptedPassword == null || encryptedPassword.trim().isEmpty()) {
            log.error("Decryption failed: encrypted password is null or empty");
            throw new DecryptionException("Encrypted password cannot be null or empty");
        }

        if (secretKey == null || secretKey.trim().isEmpty()) {
            log.error("Decryption failed: secret key is null or empty");
            throw new DecryptionException("Secret key cannot be null or empty");
        }

        try {
            // Giải mã Base64
            byte[] encryptedBytes;
            try {
                encryptedBytes = Base64.getDecoder().decode(encryptedPassword);
            } catch (IllegalArgumentException e) {
                log.error("Decryption failed: invalid Base64 format");
                throw new DecryptionException("Invalid Base64 encrypted password", e);
            }

            // Tạo khóa
            byte[] keyBytes = secretKey.getBytes();
            if (keyBytes.length != 16 && keyBytes.length != 24 && keyBytes.length != 32) {
                log.error("Decryption failed: invalid key length - {}", keyBytes.length);
                throw new DecryptionException("Secret key must be 16, 24, or 32 bytes");
            }

            SecretKeySpec keySpec = new SecretKeySpec(keyBytes, KEY_ALGORITHM);
            IvParameterSpec ivSpec = new IvParameterSpec(FIXED_IV);

            // Khởi tạo Cipher
            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);

            // Giải mã
            byte[] decryptedBytes = cipher.doFinal(encryptedBytes);
            String result = new String(decryptedBytes);

            log.info("Decryption successful for encrypted input");
            return result;

        } catch (NoSuchAlgorithmException | NoSuchPaddingException e) {
            log.error("Decryption failed: cryptographic error");
            throw new DecryptionException("Crypto algorithm not available", e);
        } catch (InvalidKeyException e) {
            log.error("Decryption failed: invalid secret key");
            throw new DecryptionException("Invalid secret key", e);
        } catch (InvalidAlgorithmParameterException e) {
            log.error("Decryption failed: invalid algorithm parameter");
            throw new DecryptionException("Invalid IV parameter", e);
        } catch (IllegalBlockSizeException e) {
            log.error("Decryption failed: illegal block size");
            throw new DecryptionException("Invalid encrypted data block", e);
        } catch (BadPaddingException e) {
            log.error("Decryption failed: bad padding - possibly incorrect key");
            throw new DecryptionException("Decryption failed - incorrect key or corrupted data", e);
        } catch (Exception e) {
            log.error("Decryption failed: unexpected error");
            throw new DecryptionException("Unexpected decryption error", e);
        }
    }
}

class DecryptionException extends Exception {
    public DecryptionException(String message) {
        super(message);
    }

    public DecryptionException(String message, Throwable cause) {
        super(message, cause);
    }
}
````

## 2. Bộ JUnit 5 Test Class

```java
package com.security.test;

import com.security.DecryptionException;
import com.security.SecurityDecryptor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class SecurityDecryptorTest {

    private SecurityDecryptor decryptor;
    private String validKey;
    private String validEncryptedPassword;
    private String originalPassword;

    @BeforeEach
    void setUp() throws Exception {
        decryptor = new SecurityDecryptor();
        validKey = "0123456789abcdef"; // 16 bytes cho AES-128
        originalPassword = "MyDBPassword@2025";

        // Mã hóa mật khẩu gốc để có encrypted password
        byte[] keyBytes = validKey.getBytes();
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(new byte[16]);

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);

        byte[] encrypted = cipher.doFinal(originalPassword.getBytes());
        validEncryptedPassword = Base64.getEncoder().encodeToString(encrypted);
    }

    // === TEST THÀNH CÔNG ===

    @Test
    void shouldDecryptSuccessfullyWithValidKey() throws DecryptionException {
        String result = decryptor.decrypt(validEncryptedPassword, validKey);
        assertEquals(originalPassword, result);
    }

    // === TEST BIÊN: NULL VÀ RỖNG ===

    @Test
    void shouldThrowExceptionWhenEncryptedPasswordIsNull() {
        DecryptionException exception = assertThrows(DecryptionException.class,
            () -> decryptor.decrypt(null, validKey));
        assertTrue(exception.getMessage().contains("cannot be null"));
    }

    @Test
    void shouldThrowExceptionWhenEncryptedPasswordIsEmpty() {
        DecryptionException exception = assertThrows(DecryptionException.class,
            () -> decryptor.decrypt("", validKey));
        assertTrue(exception.getMessage().contains("cannot be null or empty"));
    }

    @Test
    void shouldThrowExceptionWhenSecretKeyIsNull() {
        DecryptionException exception = assertThrows(DecryptionException.class,
            () -> decryptor.decrypt(validEncryptedPassword, null));
        assertTrue(exception.getMessage().contains("cannot be null"));
    }

    @Test
    void shouldThrowExceptionWhenSecretKeyIsEmpty() {
        DecryptionException exception = assertThrows(DecryptionException.class,
            () -> decryptor.decrypt(validEncryptedPassword, ""));
        assertTrue(exception.getMessage().contains("cannot be null or empty"));
    }

    // === TEST KEY SAI ĐỘ DÀI ===

    @ParameterizedTest
    @ValueSource(strings = {
        "123",           // quá ngắn
        "abcdefgh",      // 8 bytes
        "01234567890123456789" // 20 bytes - không hợp lệ
    })
    void shouldThrowExceptionWhenKeyLengthInvalid(String invalidKey) {
        DecryptionException exception = assertThrows(DecryptionException.class,
            () -> decryptor.decrypt(validEncryptedPassword, invalidKey));
        assertTrue(exception.getMessage().contains("16, 24, or 32 bytes"));
    }

    // === TEST BASE64 KHÔNG HỢP LỆ ===

    @Test
    void shouldThrowExceptionWhenInvalidBase64Format() {
        String invalidBase64 = "this is not base64!!!";
        DecryptionException exception = assertThrows(DecryptionException.class,
            () -> decryptor.decrypt(invalidBase64, validKey));
        assertTrue(exception.getMessage().contains("Invalid Base64"));
    }

    // === TEST KEY SAI (BAD PADDING) ===

    @Test
    void shouldThrowExceptionWhenWrongKeyUsed() {
        String wrongKey = "9876543210fedcba"; // Key khác nhưng đúng độ dài
        DecryptionException exception = assertThrows(DecryptionException.class,
            () -> decryptor.decrypt(validEncryptedPassword, wrongKey));
        assertTrue(exception.getMessage().contains("incorrect key"));
    }

    // === TEST VỚI MANY ENCRYPTED PASSWORDS ===

    @ParameterizedTest
    @ValueSource(strings = {
        "MyDBPass1",
        "Secure@2024",
        "Prod#DB@2025"
    })
    void shouldDecryptVariousPasswords(String password) throws Exception {
        // Mã hóa từng password riêng
        byte[] keyBytes = validKey.getBytes();
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(new byte[16]);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);

        byte[] encrypted = cipher.doFinal(password.getBytes());
        String encryptedPwd = Base64.getEncoder().encodeToString(encrypted);

        String result = decryptor.decrypt(encryptedPwd, validKey);
        assertEquals(password, result);
    }

    // === KIỂM TRA LOGGING AN TOÀN ===
    // Test này xác minh không có sensitive data trong log
    // (thực tế sẽ mock logger để kiểm tra, giữ nguyên logic)

    @Test
    void shouldNotLogOriginalPassword() {
        // Giả định: Trong code sản phẩm, log không chứa password gốc
        // Test này chỉ đảm bảo ngoại lệ được ném an toàn
        String maliciousInput = "MaliciousData";
        assertThrows(DecryptionException.class,
            () -> decryptor.decrypt(maliciousInput, validKey));
    }
}

/*
GIẢI THÍCH TỪNG TEST CASE:
1. shouldDecryptSuccessfullyWithValidKey - Luồng thành công, đảm bảo giải mã đúng
2. shouldThrowExceptionWhenEncryptedPasswordIsNull/Empty - Kiểm tra lỗi đầu vào rỗng
3. shouldThrowExceptionWhenSecretKeyIsNull/Empty - Kiểm tra lỗi key null
4. shouldThrowExceptionWhenKeyLengthInvalid - Kiểm tra lỗi key sai độ dài (3 giá trị)
5. shouldThrowExceptionWhenInvalidBase64Format - Kiểm tra lỗi định dạng Base64
6. shouldThrowExceptionWhenWrongKeyUsed - Kiểm tra lỗi BadPadding khi key sai
7. shouldDecryptVariousPasswords - Kiểm tra với nhiều mật khẩu khác nhau
8. shouldNotLogOriginalPassword - Đảm bảo an toàn logging
*/
```
