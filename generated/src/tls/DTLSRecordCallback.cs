namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial interface DtlsRecordCallback {
	/*
	 * Called when a record is accepted by the record layer.
	 * @param flags see {@link DTLSRecordFlags} for constants.
	 */
	void RecordAccepted(int flags);
}

public sealed class DtlsRecordCallbackLambda(System.Action<int> body) : DtlsRecordCallback {
	public void RecordAccepted(int a0) {
		body(a0);
	}
}
