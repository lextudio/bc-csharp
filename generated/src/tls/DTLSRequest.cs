namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class DtlsRequest {
	private readonly long recordSeq;

	private readonly byte[] message;

	private readonly ClientHello clientHello;

	internal DtlsRequest(long recordSeq, byte[] message, ClientHello clientHello) {
		this.recordSeq = recordSeq;
		this.message = message;
		this.clientHello = clientHello;
	}

	internal virtual ClientHello GetClientHello() {
		return clientHello;
	}

	internal virtual byte[] GetMessage() {
		return message;
	}

	internal virtual int GetMessageSeq() {
		return TlsUtilities.ReadUint16(message, 4);
	}

	internal virtual long GetRecordSeq() {
		return recordSeq;
	}
}
