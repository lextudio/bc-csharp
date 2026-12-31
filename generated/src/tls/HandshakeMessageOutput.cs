namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

internal partial class HandshakeMessageOutput : ByteArrayOutputStream {
	internal static int GetLength(int bodyLength) {
		return 4 + bodyLength;
	}

	internal static void Send(TlsProtocol protocol, short handshakeType, byte[] body) {
		HandshakeMessageOutput message = new HandshakeMessageOutput(handshakeType, body.Length);
		message.Write(body);
		message.Send(protocol);
	}

	internal HandshakeMessageOutput(short handshakeType) : this(handshakeType, 60) {
	}

	internal HandshakeMessageOutput(short handshakeType, int bodyLength) : base(GetLength(bodyLength)) {
		TlsUtilities.CheckUint8(handshakeType);
		TlsUtilities.WriteUint8(handshakeType, this);
		// Reserve space for length
		count += 3;
	}

	internal virtual void Send(TlsProtocol protocol) {
		// Patch actual length back in
		int bodyLength = count - 4;
		TlsUtilities.CheckUint24(bodyLength);
		TlsUtilities.WriteUint24(bodyLength, buf, 1);
		protocol.WriteHandshakeMessage(buf, 0, count);
		buf = null;
	}

	internal virtual void PrepareClientHello(ITlsHandshakeHash handshakeHash, int bindersSize) {
		// Patch actual length back in
		int bodyLength = count - 4 + bindersSize;
		TlsUtilities.CheckUint24(bodyLength);
		TlsUtilities.WriteUint24(bodyLength, buf, 1);
		handshakeHash.Update(buf, 0, count);
	}

	internal virtual void SendClientHello(TlsClientProtocol clientProtocol, ITlsHandshakeHash handshakeHash, int bindersSize) {
		if (bindersSize > 0) {
			handshakeHash.Update(buf, count - bindersSize, bindersSize);
		}
		clientProtocol.WriteHandshakeMessage(buf, 0, count);
		buf = null;
	}
}
