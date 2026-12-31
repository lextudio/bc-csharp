namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;

/// <summary>The cipher for TLS_NULL_WITH_NULL_NULL.</summary>
public partial class TlsNullNullCipher : ITlsCipher {
	public static readonly TlsNullNullCipher Instance = new TlsNullNullCipher();

	public virtual int GetCiphertextDecodeLimit(int plaintextLimit) {
		return plaintextLimit;
	}

	public virtual int GetCiphertextEncodeLimit(int plaintextLimit) {
		return plaintextLimit;
	}

	public virtual int GetPlaintextDecodeLimit(int ciphertextLimit) {
		return ciphertextLimit;
	}

	public virtual int GetPlaintextEncodeLimit(int ciphertextLimit) {
		return ciphertextLimit;
	}

	public virtual TlsEncodeResult EncodePlaintext(long seqNo, short contentType, ProtocolVersion recordVersion, int headerAllocation, byte[] plaintext, int offset, int len) {
		byte[] result = new byte[headerAllocation + len];
		JavaSystem.Arraycopy(plaintext, offset, result, headerAllocation, len);
		return new TlsEncodeResult(result, 0, result.Length, contentType);
	}

	public virtual TlsDecodeResult DecodeCiphertext(long seqNo, short recordType, ProtocolVersion recordVersion, byte[] ciphertext, int offset, int len) {
		return new TlsDecodeResult(ciphertext, offset, len, recordType);
	}

	public virtual void RekeyDecoder() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual void RekeyEncoder() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual bool UsesOpaqueRecordTypeDecode() {
		return false;
	}

	public virtual bool UsesOpaqueRecordTypeEncode() {
		return false;
	}
}
