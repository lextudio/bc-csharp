namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// RFC 9147 7. The ACK message, carried in its own content type rather than as a handshake message so
/// that it is not added to the handshake transcript.
/// </summary>
/// <remarks>
/// <code>
/// struct {
///     RecordNumber record_numbers&lt;0..2^16-1&gt;;
/// } ACK;
/// </code>
/// </remarks>
internal partial class DtlsAck {
	/// <summary>The wire size of one RecordNumber: two uint64.</summary>
	internal const int RECORD_NUMBER_LENGTH = 16;

	/// <summary>
	/// Encode a list of <see cref="DtlsRecordNumber"/> as an ACK body. An empty list is valid (RFC 9147 7.1).
	/// </summary>
	internal static byte[] Encode(Vector<object> recordNumbers) {
		int count = recordNumbers.Size();
		int bodyLength = count * RECORD_NUMBER_LENGTH;
		TlsUtilities.CheckUint16(bodyLength);
		byte[] buf = new byte[2 + bodyLength];
		TlsUtilities.WriteUint16(bodyLength, buf, 0);
		int pos = 2;
		for (int i = 0; i < count; ++i) {
			DtlsRecordNumber recordNumber = (DtlsRecordNumber)recordNumbers.ElementAt(i);
			TlsUtilities.WriteUint64(recordNumber.GetEpoch(), buf, pos);
			TlsUtilities.WriteUint64(recordNumber.GetSequenceNumber(), buf, pos + 8);
			pos += RECORD_NUMBER_LENGTH;
		}
		return buf;
	}

	/// <summary>
	/// RFC 9147 7. The record numbers of an ACK are listed "in numerically increasing order", epoch first and
	/// then sequence number, and each at most once. The accumulated list is in arrival order, which a
	/// reordered flight leaves unsorted, so the list is put in order here before it is encoded.
	/// </summary>
	/// <returns>a new Vector of the same record numbers, sorted and without duplicates.</returns>
	internal static Vector<object> Sort(Vector<object> recordNumbers) {
		int count = recordNumbers.Size();
		Vector<object> sorted = new Vector<object>(count);
		/*
		 * Insertion sort. The list is bounded by what one ACK record carries (see
		 * DTLSReliableHandshake.maxAckRecordNumbers: about a thousand entries at the largest plaintext limit,
		 * far fewer at a typical MTU) and arrives in order except where the path reordered records, so this
		 * is close to linear in practice and its quadratic worst case is still cheap. Duplicates are not
		 * expected - each accepted record contributes its number once and the replay window refuses a repeat
		 * - and are dropped defensively.
		 */
		for (int i = 0; i < count; ++i) {
			DtlsRecordNumber recordNumber = (DtlsRecordNumber)recordNumbers.ElementAt(i);
			int pos = sorted.Size();
			while (pos > 0) {
				int cmp = Compare(recordNumber, (DtlsRecordNumber)sorted.ElementAt(pos - 1));
				if (cmp == 0) {
					pos = -1;
					break;
				}
				if (cmp > 0) {
					break;
				}
				--pos;
			}
			if (pos >= 0) {
				sorted.InsertElementAt(recordNumber, pos);
			}
		}
		return sorted;
	}

	private static int Compare(DtlsRecordNumber a, DtlsRecordNumber b) {
		if (a.GetEpoch() != b.GetEpoch()) {
			return a.GetEpoch() < b.GetEpoch() ? -1 : 1;
		}
		if (a.GetSequenceNumber() != b.GetSequenceNumber()) {
			return a.GetSequenceNumber() < b.GetSequenceNumber() ? -1 : 1;
		}
		return 0;
	}

	/// <summary>Decode an ACK body.</summary>
	/// <returns>
	/// the record numbers in wire order, or null if the body is malformed. A malformed ACK is
	///         discarded rather than failing the connection (RFC 9147 4.5.2).
	/// </returns>
	internal static Vector<object> Decode(byte[] buf, int off, int len) {
		if (len < 2) {
			return null;
		}
		int bodyLength = TlsUtilities.ReadUint16(buf, off);
		if (bodyLength != len - 2 || (bodyLength % RECORD_NUMBER_LENGTH) != 0) {
			return null;
		}
		Vector<object> recordNumbers = new Vector<object>();
		int pos = off + 2;
		int count = bodyLength / RECORD_NUMBER_LENGTH;
		for (int i = 0; i < count; ++i) {
			long epoch = TlsUtilities.ReadUint64(buf, pos);
			long sequenceNumber = TlsUtilities.ReadUint64(buf, pos + 8);
			recordNumbers.AddElement(new DtlsRecordNumber(epoch, sequenceNumber));
			pos += RECORD_NUMBER_LENGTH;
		}
		return recordNumbers;
	}
}
