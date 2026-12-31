namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>RFC 9147 4. The DTLS 1.3 unified header for DTLSCiphertext records.</summary>
/// <remarks>
/// <code>
///  0 1 2 3 4 5 6 7
/// +-+-+-+-+-+-+-+-+
/// |0|0|1|C|S|L|E E|
/// +-+-+-+-+-+-+-+-+
/// </code>
/// C: connection ID present, S: 16-bit (1) or 8-bit (0) sequence number, L: length present, EE: low two bits of
/// the epoch. Records written by this implementation always use the full form (S = 1, L = 1).
/// </remarks>
internal partial class Dtls13UnifiedHeader {
	internal const int FIXED_BITS = 0x20;

	internal const int FIXED_BITS_MASK = 0xE0;

	internal const int FLAG_CID = 0x10;

	internal const int FLAG_SEQ16 = 0x08;

	internal const int FLAG_LENGTH = 0x04;

	internal const int EPOCH_BITS_MASK = 0x03;

	/// <summary>RFC 9147 4.2.3. Record number encryption needs at least 16 bytes of ciphertext.</summary>
	internal const int MIN_CIPHERTEXT_LENGTH = 16;

	private const long MAX_SEQUENCE_NUMBER = (1L << 48) - 1;

	internal static bool IsCiphertextRecord(int firstByte) {
		return (firstByte & FIXED_BITS_MASK) == FIXED_BITS;
	}

	internal static bool HasConnectionID(int firstByte) {
		return (firstByte & FLAG_CID) != 0;
	}

	internal static bool HasSeq16(int firstByte) {
		return (firstByte & FLAG_SEQ16) != 0;
	}

	internal static bool HasLength(int firstByte) {
		return (firstByte & FLAG_LENGTH) != 0;
	}

	internal static bool MatchesEpoch(int firstByte, int epoch) {
		return (firstByte & EPOCH_BITS_MASK) == (epoch & EPOCH_BITS_MASK);
	}

	internal static int GetSequenceNumberLength(int firstByte) {
		return HasSeq16(firstByte) ? 2 : 1;
	}

	/// <summary>
	/// The length of the header the first byte announces (RFC 9147 4): the connection ID is counted only when
	/// the C bit is set, whatever was negotiated, so that a record whose C bit disagrees with the negotiated
	/// connection ID is still delimited where its own length field says, and the records after it in the
	/// datagram are not lost with it. Whether the C bit agrees is checked separately, once the record is parsed.
	/// </summary>
	/// <param name="connectionIDLength">the length of the peer's negotiated connection ID (0 if none).</param>
	internal static int GetHeaderLength(int firstByte, int connectionIDLength) {
		return 1 + (HasConnectionID(firstByte) ? connectionIDLength : 0) + GetSequenceNumberLength(firstByte) + (HasLength(firstByte) ? 2 : 0);
	}

	internal static int GetWriteHeaderLength(int connectionIDLength) {
		return 1 + connectionIDLength + 2 + 2;
	}

	/// <summary>
	/// The smallest conforming header a peer may send per RFC 9147 4: first byte, connection ID, and an 8-bit
	/// sequence number, with no length field (S = 0, L = 0). Since a peer is free to use that compact form,
	/// this is what the receive limit must budget for; assuming our own (full) write form would under-report the
	/// plaintext limit and reject legal records.
	/// </summary>
	/// <returns>the minimum length of a header that may be received.</returns>
	internal static int GetMinReadHeaderLength(int connectionIDLength) {
		return 1 + connectionIDLength + 1;
	}

	/// <summary>
	/// Write a full-form header (16-bit sequence number, length present). The length field is left zero for the
	/// cipher to fill in once the ciphertext length is known.
	/// </summary>
	/// <returns>the header length.</returns>
	internal static int WriteHeader(int epoch, long sequenceNumber, byte[] connectionID, byte[] buf, int off) {
		int cidLength = null == connectionID ? 0 : connectionID.Length;
		int firstByte = FIXED_BITS | FLAG_SEQ16 | FLAG_LENGTH | (epoch & EPOCH_BITS_MASK);
		if (cidLength > 0) {
			firstByte |= FLAG_CID;
		}
		int pos = off;
		buf[pos++] = (byte)firstByte;
		if (cidLength > 0) {
			JavaSystem.Arraycopy(connectionID, 0, buf, pos, cidLength);
			pos += cidLength;
		}
		TlsUtilities.WriteUint16((int)(sequenceNumber & 0xFFFFL), buf, pos);
		pos += 2;
		TlsUtilities.WriteUint16(0, buf, pos);
		pos += 2;
		return pos - off;
	}

	/// <summary>
	/// RFC 9147 4.2.2. Reconstruct the full sequence number as the value numerically closest to 'expected' (one
	/// plus the highest successfully deprotected sequence number) whose low 'seqBitCount' bits equal 'seqBits'.
	/// </summary>
	internal static long ReconstructSequenceNumber(long expected, int seqBits, int seqBitCount) {
		long modulus = 1L << seqBitCount;
		long lowMask = modulus - 1;
		long candidate = (expected & ~lowMask) | (seqBits & lowMask);
		long best = candidate;
		long bestDistance = Distance(candidate, expected);
		long lower = candidate - modulus;
		if (lower >= 0) {
			long d = Distance(lower, expected);
			if (d < bestDistance) {
				best = lower;
				bestDistance = d;
			}
		}
		long upper = candidate + modulus;
		if (upper <= MAX_SEQUENCE_NUMBER) {
			long d = Distance(upper, expected);
			if (d < bestDistance) {
				best = upper;
			}
		}
		return best;
	}

	private static long Distance(long a, long b) {
		return a > b ? a - b : b - a;
	}
}
