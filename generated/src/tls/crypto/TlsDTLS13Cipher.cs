namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// The optional DTLS 1.3 (RFC 9147) record protection extension to <see cref="ITlsCipher"/>, implemented by ciphers
/// that can protect DTLS 1.3 records.
/// </summary>
public partial interface ITlsDtls13Cipher {
	/// <summary>
	/// Encode the passed in plaintext as a DTLS 1.3 protected record (RFC 9147 4). The supplied unified header is
	/// the AEAD additional data; when its L bit is set the (zeroed) length field is filled in by this method. The
	/// returned record holds the header, with record number encryption (RFC 9147 4.2.3) applied to its sequence
	/// number bytes, followed by the encrypted record.
	/// </summary>
	/// <param name="seqNo">the 64-bit record sequence number (the epoch is not included, unlike DTLS 1.2).</param>
	/// <param name="contentType">the true content type, written into the DTLSInnerPlaintext.</param>
	/// <param name="header">array holding the unified header with the sequence number in the clear.</param>
	/// <param name="headerOff">offset of the header in the array.</param>
	/// <param name="headerLen">length of the header.</param>
	/// <param name="plaintext">array holding input plaintext to the cipher.</param>
	/// <param name="offset">offset into input array the plaintext starts at.</param>
	/// <param name="len">length of the plaintext in the array.</param>
	/// <returns>
	/// A <see cref="TlsEncodeResult"/> whose buffer holds the complete record (header followed by ciphertext),
	///         with 'recordType' set to the first byte of the unified header.
	/// </returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	TlsEncodeResult EncodeDTLS13Plaintext(long seqNo, short contentType, byte[] header, int headerOff, int headerLen, byte[] plaintext, int offset, int len);

	/// <summary>
	/// Decrypt (in place) the record number of a received DTLS 1.3 protected record (RFC 9147 4.2.3). The record
	/// starts with its unified header; at least 16 bytes of ciphertext must follow the header.
	/// </summary>
	/// <param name="record">array holding the received record.</param>
	/// <param name="recordOff">offset of the record (its unified header) in the array.</param>
	/// <param name="recordLen">length of the record.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	void DecryptDTLS13RecordNumber(byte[] record, int recordOff, int recordLen);

	/// <summary>
	/// Decode a received DTLS 1.3 protected record. The unified header (with the sequence number already decrypted)
	/// at 'recordOff' is the AEAD additional data, and the ciphertext immediately follows it.
	/// </summary>
	/// <param name="seqNo">the 64-bit record sequence number reconstructed by the caller (the epoch is not included).</param>
	/// <param name="record">array holding the received record.</param>
	/// <param name="recordOff">offset of the record (its unified header) in the array.</param>
	/// <param name="headerLen">length of the unified header.</param>
	/// <param name="ciphertextLen">length of the ciphertext following the header.</param>
	/// <returns>A <see cref="TlsDecodeResult"/> containing the result of decoding.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	TlsDecodeResult DecodeDTLS13Ciphertext(long seqNo, byte[] record, int recordOff, int headerLen, int ciphertextLen);
}
