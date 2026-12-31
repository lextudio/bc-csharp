namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

internal partial class DtlsReassembler {
	/*
	 * Bounds the number of gaps tracked for one message.
	 * <p>
	 * Limits the amount of fragmentation a malicious peer can cause. While at the limit a fragment that would
	 * split a range is ignored; retransmission is then relied on to complete the message.
	 */
	private const int MinMissingRangesLimit = 64;

	/*
	 * No 'final' modifiers so that it works in earlier JDKs
	 */
	private short m_msg_type;

	private byte[] m_body;

	private int maxMissingRanges;

	private Vector<object> m_missing = new Vector<object>();

	internal DtlsReassembler(short msg_type, int length) {
		this.m_msg_type = msg_type;
		this.m_body = new byte[length];
		this.maxMissingRanges = JavaMath.Max(MinMissingRangesLimit, length / 1024);
		this.m_missing.AddElement(new DtlsReassembler.Range(0, length));
	}

	internal virtual short MsgType {
		get {
			return m_msg_type;
		}
	}

	internal virtual byte[] GetBodyIfComplete() {
		return m_missing.IsEmpty() ? m_body : null;
	}

	/// <returns>
	/// the offset of the first byte of this message that has not been received yet, or -1 once the
	///         message is complete. Supports the RFC 9147 7.1 out-of-order ACK trigger: a fragment that does
	///         not begin here is not the next piece of this message.
	/// </returns>
	internal virtual int GetNextExpectedOffset() {
		return m_missing.IsEmpty() ? -1 : ((DtlsReassembler.Range)m_missing.FirstElement()).start;
	}

	/// <summary>
	/// Whether a fragment with these parameters is one this reassembler could hold, which is the difference
	/// between a fragment that is rejected outright and one that is merely already held. RFC 9147 7.1
	/// acknowledges a record whose message was discarded because a previous copy had been received, but not
	/// one whose message was rejected, and only the reassembler knows which of the two happened.
	/// </summary>
	/// <returns>true if the fragment belongs to this message.</returns>
	internal virtual bool AcceptsFragment(short msg_type, int length, int fragment_offset, int fragment_length) {
		return this.m_msg_type == msg_type && this.m_body.Length == length && fragment_offset + fragment_length <= length;
	}

	/// <returns>
	/// true if the fragment contributed at least one byte (or completed an empty message), false if
	///         it was ignored, whether because it was rejected or because every byte of it was already held.
	///         <c>acceptsFragment(short, int, int, int)</c> separates those two cases.
	/// </returns>
	internal virtual bool ContributeFragment(short msg_type, int length, byte[] buf, int off, int fragment_offset, int fragment_length) {
		int fragment_end = fragment_offset + fragment_length;
		if (!AcceptsFragment(msg_type, length, fragment_offset, fragment_length)) {
			return false;
		}
		// NOTE: Empty messages still require an empty fragment to complete it
		if (fragment_length == 0) {
			if (fragment_offset == 0 && !m_missing.IsEmpty() && ((DtlsReassembler.Range)m_missing.FirstElement()).end == 0) {
				m_missing.RemoveElementAt(0);
				return true;
			}
			return false;
		}
		bool contributed = false;
		for (int i = FindStartIndex(fragment_offset); i < m_missing.Size(); ++i) {
			DtlsReassembler.Range range = (DtlsReassembler.Range)m_missing.ElementAt(i);
			if (range.start >= fragment_end) {
				break;
			}
			if (range.end <= fragment_offset) {
				continue;
			}
			int copyStart = JavaMath.Max(range.start, fragment_offset);
			int copyEnd = JavaMath.Min(range.end, fragment_end);
			int copyLength = copyEnd - copyStart;
			if (copyStart == range.start) {
				if (copyEnd == range.end) {
					// TODO[tls] It should be possible to handle all removals together at the end (linearly)
					m_missing.RemoveElementAt(i--);
				}
				else {
					range.start = copyEnd;
				}
			}
			else {
				if (copyEnd != range.end) {
					// Splitting this range would exceed the limit, so ignore the fragment
					if (m_missing.Size() >= maxMissingRanges) {
						continue;
					}
					m_missing.InsertElementAt(new DtlsReassembler.Range(copyEnd, range.end), ++i);
				}
				range.end = copyStart;
			}
			JavaSystem.Arraycopy(buf, off + copyStart - fragment_offset, m_body, copyStart, copyLength);
			contributed = true;
		}
		return contributed;
	}

	/// <summary>
	/// Find the index of the first range that might overlap a fragment starting at fragment_offset. The ranges are
	/// sorted and disjoint, so every earlier one ends at or below fragment_offset and could only be skipped over.
	/// </summary>
	private int FindStartIndex(int fragment_offset) {
		int lo = 0;
		int hi = m_missing.Size();
		while (lo < hi) {
			int mid = (lo + hi) >>> 1;
			if (((DtlsReassembler.Range)m_missing.ElementAt(mid)).end > fragment_offset) {
				hi = mid;
			}
			else {
				lo = mid + 1;
			}
		}
		return lo;
	}

	internal virtual void Reset() {
		this.m_missing.RemoveAllElements();
		this.m_missing.AddElement(new DtlsReassembler.Range(0, m_body.Length));
	}

	internal partial class Range {
		internal int start;

		internal int end;

		internal Range(int start, int end) {
			this.start = start;
			this.end = end;
		}
	}
}
