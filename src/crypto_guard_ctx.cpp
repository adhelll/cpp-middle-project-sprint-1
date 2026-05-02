#include "crypto_guard_ctx.h"
#include <array>
#include <cstddef>
#include <iostream>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <ranges>

namespace CryptoGuard {

class OpenSSLException : public std::runtime_error {
public:
    OpenSSLException(const std::string &msg) : std::runtime_error(""), errorCode_(ERR_get_error()) {
        std::array<char, ERROR_BUF_SIZE> errorBuf;
        ERR_error_string_n(errorCode_, errorBuf.data(), errorBuf.size());
        errorStr_ = errorBuf.data();

        if (!msg.empty()) {
            errorStr_ = msg + ": " + errorStr_;
        }
    }

    const char *what() const noexcept override { return errorStr_.c_str(); }

private:
    static constexpr size_t ERROR_BUF_SIZE = 256;
    std::string errorStr_;
    unsigned long errorCode_;
};

template <typename T, auto Create, auto Delete>
class ContextHolder {
public:
    ContextHolder() : ctx(Create()) {
        if (!ctx) {
            throw std::runtime_error("Failed to create context");
        }
    }

    T *Get() { return ctx.get(); }

private:
    struct Deleter {
        void operator()(T *ptr) const {
            if (ptr)
                Delete(ptr);
        }
    };

    using Ptr = std::unique_ptr<T, Deleter>;
    Ptr ctx;
};

using CryptContextHolder = ContextHolder<EVP_CIPHER_CTX, EVP_CIPHER_CTX_new, EVP_CIPHER_CTX_free>;
using ChecksumContextHolder = ContextHolder<EVP_MD_CTX, EVP_MD_CTX_new, EVP_MD_CTX_free>;

class CryptoGuardCtx::Impl {
public:
    Impl() { OpenSSL_add_all_algorithms(); }
    ~Impl() { EVP_cleanup(); }

    void EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
        CryptProcess(inStream, outStream, password, true);
    }

    void DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
        CryptProcess(inStream, outStream, password, false);
    }

    std::string CalculateChecksum(std::iostream &inStream) {
        ChecksumContextHolder holder;
        ValidateStream(inStream, "input");
        if (!EVP_DigestInit_ex2(holder.Get(), EVP_sha256(), NULL)) {
            throw OpenSSLException("Error EVP digest init");
        }

        std::array<unsigned char, EVP_MAX_MD_SIZE> inBuf;
        unsigned int mdLen;
        do {
            auto bytesRead = ValidateRead(inStream, inBuf);
            if (!EVP_DigestUpdate(holder.Get(), inBuf.data(), bytesRead)) {
                throw OpenSSLException{"Failed to update checksum calculation"};
            }
        } while (!inStream.eof());

        if (!EVP_DigestFinal_ex(holder.Get(), inBuf.data(), &mdLen)) {
            throw OpenSSLException{"Message digest finalization failed.\n"};
        }

        return std::string{reinterpret_cast<char *>(inBuf.data()), mdLen};
    }

private:
    static constexpr size_t BUF_SIZE = 1024;
    static constexpr size_t ERROR_BUF_SIZE = 64;

    struct AesCipherParams {
        static const size_t KEY_SIZE = 32;             // AES-256 key size
        static const size_t IV_SIZE = 16;              // AES block size (IV length)
        const EVP_CIPHER *cipher = EVP_aes_256_cbc();  // Cipher algorithm

        int encrypt;                              // 1 for encryption, 0 for decryption
        std::array<unsigned char, KEY_SIZE> key;  // Encryption key
        std::array<unsigned char, IV_SIZE> iv;    // Initialization vector
    };

    AesCipherParams CreateCipherParamsFromPassword(std::string_view password, bool encrypt) {
        if (password.empty()) {
            throw std::runtime_error("Password is empty");
        }

        AesCipherParams params;
        constexpr std::array<unsigned char, 8> salt = {'1', '2', '3', '4', '5', '6', '7', '8'};

        int result = EVP_BytesToKey(params.cipher, EVP_sha256(), salt.data(),
                                    reinterpret_cast<const unsigned char *>(password.data()), password.size(), 1,
                                    params.key.data(), params.iv.data());

        if (result == 0) {
            throw OpenSSLException{"Failed to create a key from password"};
        }

        params.encrypt = encrypt ? 1 : 0;
        return params;
    }

    void ValidateStream(std::iostream &stream, const std::string &type) {
        if (!stream.good()) {
            throw std::runtime_error("Invalid stream " + type);
        }
    }

    template <std::ranges::contiguous_range T>
    static size_t ValidateRead(std::iostream &inStream, T &inBuf) {
        inStream.read(reinterpret_cast<char *>(inBuf.data()), inBuf.size());
        size_t bytesRead = inStream.gcount();
        if (bytesRead == 0 && inStream.bad()) {
            throw std::runtime_error("Input stream error during read");
        }

        return bytesRead;
    }

    template <std::ranges::contiguous_range T>
    static void ValidateWrite(std::iostream &outStream, T &outBuf, int outLen) {
        if (outLen < 0) {
            throw std::runtime_error("Invalid result len");
        }
        outStream.write(reinterpret_cast<char *>(outBuf.data()), outLen);

        if (outStream.bad()) {
            throw std::runtime_error("Output stream error during read");
        }
    }

    void CryptProcess(std::iostream &inStream, std::iostream &outStream, std::string_view password, bool encrypt) {
        ValidateStream(inStream, "input");
        ValidateStream(outStream, "output");
        auto params = CreateCipherParamsFromPassword(password, encrypt);
        CryptContextHolder holder;

        EVP_CipherInit_ex(holder.Get(), params.cipher, nullptr, params.key.data(), params.iv.data(), params.encrypt);

        std::array<unsigned char, BUF_SIZE + EVP_MAX_BLOCK_LENGTH> outBuf;
        std::array<unsigned char, BUF_SIZE> inBuf;
        int outLen;
        do {
            auto bytesRead = ValidateRead(inStream, inBuf);
            if (!EVP_CipherUpdate(holder.Get(), outBuf.data(), &outLen, inBuf.data(), bytesRead)) {
                throw OpenSSLException("Cipher update error");
            }
            ValidateWrite(outStream, outBuf, outLen);
        } while (!inStream.eof());

        if (!EVP_CipherFinal_ex(holder.Get(), outBuf.data(), &outLen)) {
            throw OpenSSLException("Cipher final error");
        }
        ValidateWrite(outStream, outBuf, outLen);
    }
};

CryptoGuardCtx::CryptoGuardCtx() : impl_(std::make_unique<Impl>()) {}

CryptoGuardCtx::~CryptoGuardCtx() = default;

void CryptoGuardCtx::EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    impl_->EncryptFile(inStream, outStream, password);
}

void CryptoGuardCtx::DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    impl_->DecryptFile(inStream, outStream, password);
}

std::string CryptoGuardCtx::CalculateChecksum(std::iostream &inStream) { return impl_->CalculateChecksum(inStream); }

}  // namespace CryptoGuard