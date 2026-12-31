namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// RFC 9147 7.2. Tracks which record carried which handshake fragment of the current outbound flight, so
/// that an ACK retires exactly the fragments it covers and a retransmission resends only what is left.
/// </summary>
/// <remarks>
/// A fragment may be registered more than once, under a different record number each time it is sent. It
/// is acknowledged as soon as any one of those records is acknowledged.
/// </remarks>
internal partial class Dtls13FlightTracker {
	/// <summary>One handshake fragment of the current outbound flight.</summary>
	internal sealed partial class Fragment {
		internal readonly int messageSeq;

		internal readonly int fragmentOffset;

		internal readonly int fragmentLength;

		/*
		 * RFC 9147 5.8.1. The epoch the fragment was first sent at, which is the epoch it must be retransmitted
		 * at: a DTLS 1.3 flight straddles an epoch change, and once the handshake completes the write epoch has
		 * moved on past the keys a peer that is still retransmitting can read. Negative until a record number
		 * is registered, which means nothing was actually written.
		 */
		internal int epoch = -1;

		internal bool acknowledged = false;

		internal Fragment(int messageSeq, int fragmentOffset, int fragmentLength) {
			this.messageSeq = messageSeq;
			this.fragmentOffset = fragmentOffset;
			this.fragmentLength = fragmentLength;
		}

		internal int GetEpoch() {
			return epoch;
		}

		internal int GetMessageSeq() {
			return messageSeq;
		}

		internal int GetFragmentOffset() {
			return fragmentOffset;
		}

		internal int GetFragmentLength() {
			return fragmentLength;
		}

		internal string Key() {
			return messageSeq + ":" + fragmentOffset + ":" + fragmentLength;
		}
	}

	// record number -> Fragment
	private Hashtable<object, object> carriers = new Hashtable<object, object>();

	// fragment key -> Fragment, so the same fragment sent twice is one entry
	private Hashtable<object, object> fragments = new Hashtable<object, object>();

	// fragments in registration order, for deterministic retransmission
	private Vector<object> order = new Vector<object>();

	internal virtual void Reset() {
		carriers = new Hashtable<object, object>();
		fragments = new Hashtable<object, object>();
		order = new Vector<object>();
	}

	internal virtual void Register(DtlsRecordNumber recordNumber, int messageSeq, int fragmentOffset, int fragmentLength) {
		Dtls13FlightTracker.Fragment fragment = new Dtls13FlightTracker.Fragment(messageSeq, fragmentOffset, fragmentLength);
		string key = fragment.Key();
		Dtls13FlightTracker.Fragment existing = (Dtls13FlightTracker.Fragment)fragments.Get(key);
		if (null == existing) {
			fragments.Put(key, fragment);
			order.AddElement(fragment);
			existing = fragment;
		}
		if (null != recordNumber) {
			carriers.Put(recordNumber, existing);
			if (existing.epoch < 0) {
				existing.epoch = (int)recordNumber.GetEpoch();
			}
		}
	}

	internal virtual void Acknowledge(Vector<object> recordNumbers) {
		for (int i = 0; i < recordNumbers.Size(); ++i) {
			Dtls13FlightTracker.Fragment fragment = (Dtls13FlightTracker.Fragment)carriers.Get(recordNumbers.ElementAt(i));
			if (null != fragment) {
				fragment.acknowledged = true;
			}
		}
	}

	internal virtual bool IsEmpty() {
		return order.IsEmpty();
	}

	/// <returns>
	/// true if any registered fragment has not been acknowledged; false when every one has been, and
	///         so also when nothing was registered.
	/// </returns>
	internal virtual bool HasOutstanding() {
		Enumeration<object> e = order.Elements();
		while (e.HasMoreElements()) {
			if (!((Dtls13FlightTracker.Fragment)e.NextElement()).acknowledged) {
				return true;
			}
		}
		return false;
	}

	/// <returns>the fragments not yet acknowledged, in the order they were first registered.</returns>
	internal virtual Vector<object> GetOutstanding() {
		Vector<object> outstanding = new Vector<object>();
		Enumeration<object> e = order.Elements();
		while (e.HasMoreElements()) {
			Dtls13FlightTracker.Fragment fragment = (Dtls13FlightTracker.Fragment)e.NextElement();
			if (!fragment.acknowledged) {
				outstanding.AddElement(fragment);
			}
		}
		return outstanding;
	}
}
