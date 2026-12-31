namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// RFC 9147 4. An unpacked record number: the epoch and sequence number of a single DTLS record.
/// </summary>
/// <remarks>
/// <code>
/// struct {
///     uint64 epoch;
///     uint64 sequence_number;
/// } RecordNumber;
/// </code>
/// Used in the ACK message (RFC 9147 7) and to track which record carried which handshake fragment.
/// </remarks>
internal sealed partial class DtlsRecordNumber {
	private readonly long epoch;

	private readonly long sequenceNumber;

	internal DtlsRecordNumber(long epoch, long sequenceNumber) {
		this.epoch = epoch;
		this.sequenceNumber = sequenceNumber;
	}

	internal long GetEpoch() {
		return epoch;
	}

	internal long GetSequenceNumber() {
		return sequenceNumber;
	}

	public override bool Equals(object other) {
		if ((object)this == (object)other) {
			return true;
		}
		if (!(other is DtlsRecordNumber)) {
			return false;
		}
		DtlsRecordNumber that = (DtlsRecordNumber)other;
		return this.epoch == that.epoch && this.sequenceNumber == that.sequenceNumber;
	}

	public override int GetHashCode() {
		long value = epoch * 31 + sequenceNumber;
		return (int)(value ^ (value >>> 32));
	}

	public override string ToString() {
		return "epoch " + epoch + " seq " + sequenceNumber;
	}
}
