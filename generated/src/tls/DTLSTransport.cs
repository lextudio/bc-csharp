namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class DtlsTransport : IDatagramTransport {
	private readonly DtlsRecordLayer recordLayer;

	internal DtlsTransport(DtlsRecordLayer recordLayer) {
		this.recordLayer = recordLayer;
	}

	/// <summary>
	/// Package-private access to the record layer behind this transport. There is no application-facing
	/// contract here, and none is implied: this widens no published API, and nothing outside this package can
	/// reach it. It exists because the package-private DTLS 1.3 machinery - a post-handshake key update, for
	/// one - has no application-facing entry point, any more than <see cref="TlsProtocol"/> has one for TLS.
	/// </summary>
	internal virtual DtlsRecordLayer GetRecordLayer() {
		return recordLayer;
	}

	public virtual int ReceiveLimit {
		get {
			return recordLayer.ReceiveLimit;
		}
	}

	public virtual int SendLimit {
		get {
			return recordLayer.SendLimit;
		}
	}

	public virtual int Receive(byte[] buf, int off, int len, int waitMillis) {
		return Receive(buf, off, len, waitMillis, null);
	}

	/// <summary>A waitMillis of zero is interpreted as an infinite timeout.</summary>
	public virtual int Receive(byte[] buf, int off, int len, int waitMillis, IDtlsRecordCallback recordCallback) {
		if (null == buf) {
			throw new System.ArgumentNullException(null, "'buf' cannot be null");
		}
		if (off < 0 || off >= buf.Length) {
			throw new System.ArgumentException("'off' is an invalid offset: " + off);
		}
		if (len < 0 || len > buf.Length - off) {
			throw new System.ArgumentException("'len' is an invalid length: " + len);
		}
		if (waitMillis < 0) {
			throw new System.ArgumentException("'waitMillis' cannot be negative");
		}
		try {
			return recordLayer.Receive(buf, off, len, waitMillis, recordCallback);
		}
		catch (TlsFatalAlertReceived fatalAlertReceived) {
			//            assert recordLayer.isFailed();
			throw fatalAlertReceived;
		}
		catch (TlsFatalAlert fatalAlert) {
			recordLayer.Fail(fatalAlert.AlertDescription);
			throw fatalAlert;
		}
		catch (InterruptedIOException e) {
			throw e;
		}
		catch (System.IO.IOException e) {
			recordLayer.Fail(AlertDescription.internal_error);
			throw e;
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			recordLayer.Fail(AlertDescription.internal_error);
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}

	public virtual int ReceivePending(byte[] buf, int off, int len) {
		return ReceivePending(buf, off, len, null);
	}

	public virtual int ReceivePending(byte[] buf, int off, int len, IDtlsRecordCallback recordCallback) {
		if (null == buf) {
			throw new System.ArgumentNullException(null, "'buf' cannot be null");
		}
		if (off < 0 || off >= buf.Length) {
			throw new System.ArgumentException("'off' is an invalid offset: " + off);
		}
		if (len < 0 || len > buf.Length - off) {
			throw new System.ArgumentException("'len' is an invalid length: " + len);
		}
		try {
			return recordLayer.ReceivePending(buf, off, len, recordCallback);
		}
		catch (TlsFatalAlertReceived fatalAlertReceived) {
			//            assert recordLayer.isFailed();
			throw fatalAlertReceived;
		}
		catch (TlsFatalAlert fatalAlert) {
			recordLayer.Fail(fatalAlert.AlertDescription);
			throw fatalAlert;
		}
		catch (InterruptedIOException e) {
			throw e;
		}
		catch (System.IO.IOException e) {
			recordLayer.Fail(AlertDescription.internal_error);
			throw e;
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			recordLayer.Fail(AlertDescription.internal_error);
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}

	public virtual void Send(byte[] buf, int off, int len) {
		if (null == buf) {
			throw new System.ArgumentNullException(null, "'buf' cannot be null");
		}
		if (off < 0 || off >= buf.Length) {
			throw new System.ArgumentException("'off' is an invalid offset: " + off);
		}
		if (len < 0 || len > buf.Length - off) {
			throw new System.ArgumentException("'len' is an invalid length: " + len);
		}
		try {
			recordLayer.Send(buf, off, len);
		}
		catch (TlsFatalAlert fatalAlert) {
			recordLayer.Fail(fatalAlert.AlertDescription);
			throw fatalAlert;
		}
		catch (InterruptedIOException e) {
			throw e;
		}
		catch (System.IO.IOException e) {
			recordLayer.Fail(AlertDescription.internal_error);
			throw e;
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			recordLayer.Fail(AlertDescription.internal_error);
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}

	public virtual void Close() {
		recordLayer.Close();
	}
}
