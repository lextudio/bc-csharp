namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public partial class HeartbeatMessage {
	public static HeartbeatMessage Create(ITlsContext context, short type, byte[] payload) {
		return Create(context, type, payload, 16);
	}

	public static HeartbeatMessage Create(ITlsContext context, short type, byte[] payload, int paddingLength) {
		byte[] padding = context.NonceGenerator.GenerateNonce(paddingLength);
		return new HeartbeatMessage(type, payload, padding);
	}

	protected short type;

	protected byte[] payload;

	protected byte[] padding;

	public HeartbeatMessage(short type, byte[] payload, byte[] padding) {
		if (!HeartbeatMessageType.IsValid(type)) {
			throw new System.ArgumentException("'type' is not a valid HeartbeatMessageType value");
		}
		if (null == payload || payload.Length >= (1 << 16)) {
			throw new System.ArgumentException("'payload' must have length < 2^16");
		}
		if (null == padding || padding.Length < 16) {
			throw new System.ArgumentException("'padding' must have length >= 16");
		}
		this.type = type;
		this.payload = payload;
		this.padding = padding;
	}

	public virtual int PaddingLength {
		get {
			/*
			 * RFC 6520 4. The padding of a received HeartbeatMessage message MUST be ignored
			 */
			return padding.Length;
		}
	}

	public virtual byte[] Payload {
		get {
			return payload;
		}
	}

	public virtual short Type {
		get {
			return type;
		}
	}

	/// <summary>Encode this <see cref="HeartbeatMessage"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint8(type, output_);
		TlsUtilities.CheckUint16(payload.Length);
		TlsUtilities.WriteUint16(payload.Length, output_);
		output_.Write(payload);
		output_.Write(padding);
	}

	/// <summary>Parse a <see cref="HeartbeatMessage"/> from an <c>InputStream</c>.</summary>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="HeartbeatMessage"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static HeartbeatMessage Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short type = TlsUtilities.ReadUint8(input_);
		if (!HeartbeatMessageType.IsValid(type)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		int payload_length = TlsUtilities.ReadUint16(input_);
		HeartbeatMessage.PayloadBuffer buf = new HeartbeatMessage.PayloadBuffer();
		Streams.PipeAll(input_, buf);
		byte[] payload = buf.GetPayload(payload_length);
		if (null == payload) {
			/*
			 * RFC 6520 4. If the payload_length of a received HeartbeatMessage is too large, the
			 * received HeartbeatMessage MUST be discarded silently.
			 */
			return null;
		}
		byte[] padding = buf.GetPadding(payload_length);
		return new HeartbeatMessage(type, payload, padding);
	}

	internal partial class PayloadBuffer : ByteArrayOutputStream {
		internal virtual byte[] GetPayload(int payloadLength) {
			/*
			 * RFC 6520 4. The padding_length MUST be at least 16.
			 */
			int maxPayloadLength = count - 16;
			if (payloadLength > maxPayloadLength) {
				return null;
			}
			return Arrays.CopyOf(buf, payloadLength);
		}

		internal virtual byte[] GetPadding(int payloadLength) {
			return TlsUtilities.CopyOfRangeExact(buf, payloadLength, count);
		}
	}
}
