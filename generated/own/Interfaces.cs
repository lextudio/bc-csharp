// Methods that only one of the two libraries has in an interface, by means of those that the other has. A class has to implement one of each pair:
// with neither, the two call each other until the stack is full.
namespace Org.BouncyCastle.Crypto {
	// GetType() is the method of this interface in the Java library, which returns a text, not the one of System.Object
	public partial interface ICharToByteConverter { string Name => this.GetType(); }
}
namespace Org.BouncyCastle.Crypto.Digests {
	public partial class Haraka256Digest : IDigest { public int GetByteLength() => 32; }
	public partial class Haraka512Digest : IDigest { public int GetByteLength() => 64; }
}
namespace Org.BouncyCastle.Crypto.Signers.Lms {
	public partial class LmsContext { public int GetByteLength() => digest.GetByteLength(); }
}
namespace Org.BouncyCastle.Tls.Crypto {
	public partial interface TlsStreamSigner { System.IO.Stream Stream => GetOutputStream(); }
	public partial interface TlsStreamVerifier { System.IO.Stream Stream => GetOutputStream(); }
	public partial interface Tls13Verifier { System.IO.Stream Stream => GetOutputStream(); }
	public partial interface TlsCipher {
		int GetCiphertextEncodeLimit(int plaintextLength, int plaintextLimit) => GetCiphertextEncodeLimit(plaintextLimit);
		int GetPlaintextLimit(int ciphertextLimit) => GetPlaintextDecodeLimit(ciphertextLimit);
		bool UsesOpaqueRecordType => UsesOpaqueRecordTypeDecode();
	}
}
namespace Org.BouncyCastle.Tls.Crypto.Impl {
	public partial interface TlsSuiteMac {
		byte[] CalculateMac(long seqNo, short type, byte[] message, int offset, int length) => CalculateMac(seqNo, type, null, message, offset, length);
		byte[] CalculateMacConstantTime(long seqNo, short type, byte[] message, int offset, int length, int expectedLength, byte[] randomData) =>
			CalculateMacConstantTime(seqNo, type, null, message, offset, length, expectedLength, randomData);
	}
	public partial interface TlsAeadCipherImpl {
		// Used by nobody in the library; BcTlsAeadCipherImpl has its own, which takes additional data
		void Init(byte[] nonce, int macSize, byte[] additionalData) { if (additionalData != null) throw new System.NotSupportedException("additional data belongs to DoFinal"); Init(nonce, macSize); }
		int DoFinal(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) => DoFinal(null, input, inputOffset, inputLength, output, outputOffset);
	}
}
