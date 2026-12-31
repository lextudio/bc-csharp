namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial interface IDtlsRecordCallback {
	/// <summary>Called when a record is accepted by the record layer.</summary>
	/// <param name="flags">see <see cref="DtlsRecordFlags"/> for constants.</param>
	void RecordAccepted(int flags);
}

public sealed class DtlsRecordCallbackLambda(System.Action<int> body) : IDtlsRecordCallback {
	public void RecordAccepted(int a0) {
		body(a0);
	}
}
