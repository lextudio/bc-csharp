namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;

/// <summary>Base interface for a TLS bulk cipher.</summary>
public partial interface ITlsCipher {
	/// <summary>
	/// Return the maximum input size for a ciphertext given a maximum output size for the plaintext
	/// of plaintextLimit bytes.
	/// </summary>
	/// <param name="plaintextLimit">the maximum output size for the plaintext.</param>
	/// <returns>the maximum input size of the ciphertext for plaintextLimit bytes of output.</returns>
	int GetCiphertextDecodeLimit(int plaintextLimit);

	/// <summary>
	/// Return the maximum output size for a ciphertext given a maximum input size for the plaintext of
	/// plaintextLimit bytes.
	/// </summary>
	/// <param name="plaintextLimit">the maximum input size for the plaintext.</param>
	/// <returns>the maximum output size of the ciphertext for plaintextLimit bytes of input.</returns>
	int GetCiphertextEncodeLimit(int plaintextLimit) {
		return GetCiphertextEncodeLimit(plaintextLimit, plaintextLimit);
	}

	/// <summary>
	/// Return the maximum output size for the plaintext given a maximum input size for the ciphertext of
	/// ciphertextLimit bytes.
	/// </summary>
	/// <param name="ciphertextLimit">the maximum input size for the ciphertext.</param>
	/// <returns>the maximum output size of the plaintext for ciphertextLimit bytes of input.</returns>
	int GetPlaintextDecodeLimit(int ciphertextLimit) {
		return GetPlaintextLimit(ciphertextLimit);
	}

	/// <summary>
	/// Return the maximum input size for the plaintext given a maximum output size for the ciphertext of
	/// ciphertextLimit bytes.
	/// </summary>
	/// <param name="ciphertextLimit">the maximum output size for the ciphertext.</param>
	/// <returns>the maximum input size of the plaintext for ciphertextLimit bytes of output.</returns>
	int GetPlaintextEncodeLimit(int ciphertextLimit) {
		return GetPlaintextLimit(ciphertextLimit);
	}

	/// <summary>Encode the passed in plaintext using the current bulk cipher.</summary>
	/// <param name="seqNo">sequence number of the message represented by plaintext.</param>
	/// <param name="contentType">content type of the message represented by plaintext.</param>
	/// <param name="recordVersion"><see cref="ProtocolVersion"/> used for the record.</param>
	/// <param name="headerAllocation">extra bytes to allocate at start of returned byte array.</param>
	/// <param name="plaintext">array holding input plaintext to the cipher.</param>
	/// <param name="offset">offset into input array the plaintext starts at.</param>
	/// <param name="len">length of the plaintext in the array.</param>
	/// <returns>
	/// A <see cref="TlsEncodeResult"/> containing the result of encoding (after 'headerAllocation' unused bytes).
	/// </returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	// TODO[api] Add a parameter for how much (D)TLSInnerPlaintext padding to add
	TlsEncodeResult EncodePlaintext(long seqNo, short contentType, ProtocolVersion recordVersion, int headerAllocation, byte[] plaintext, int offset, int len);

	/// <summary>Decode the passed in ciphertext using the current bulk cipher.</summary>
	/// <param name="seqNo">sequence number of the message represented by ciphertext.</param>
	/// <param name="recordType">content type used in the record for this message.</param>
	/// <param name="recordVersion"><see cref="ProtocolVersion"/> used for the record.</param>
	/// <param name="ciphertext">array holding input ciphertext to the cipher.</param>
	/// <param name="offset">offset into input array the ciphertext starts at.</param>
	/// <param name="len">length of the ciphertext in the array.</param>
	/// <returns>A <see cref="TlsDecodeResult"/> containing the result of decoding.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	TlsDecodeResult DecodeCiphertext(long seqNo, short recordType, ProtocolVersion recordVersion, byte[] ciphertext, int offset, int len);

	void RekeyDecoder();

	void RekeyEncoder();

	bool UsesOpaqueRecordTypeDecode() {
		return UsesOpaqueRecordType;
	}

	bool UsesOpaqueRecordTypeEncode() {
		return UsesOpaqueRecordType;
	}
}
