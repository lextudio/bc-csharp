namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// RFC 9147 7. Receives ACK records from the record layer. ACK is a content type rather than a handshake
/// message, so it does not reach the handshake through the normal message path.
/// </summary>
internal partial interface IDtlsAckListener {
	/// <param name="recordNumbers">the acknowledged <see cref="DtlsRecordNumber"/>s, in the order they appeared.</param>
	void ReceivedAck(Vector<object> recordNumbers);
}

internal sealed class IDtlsAckListenerLambda(System.Action<Vector<object>> body) : IDtlsAckListener {
	public void ReceivedAck(Vector<object> a0) {
		body(a0);
	}
}
