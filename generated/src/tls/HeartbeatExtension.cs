namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class HeartbeatExtension {
	protected short mode;

	public HeartbeatExtension(short mode) {
		if (!HeartbeatMode.IsValid(mode)) {
			throw new System.ArgumentException("'mode' is not a valid HeartbeatMode value");
		}
		this.mode = mode;
	}

	public virtual short Mode {
		get {
			return mode;
		}
	}

	/// <summary>Encode this <see cref="HeartbeatExtension"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint8(mode, output_);
	}

	/// <summary>Parse a <see cref="HeartbeatExtension"/> from an <c>InputStream</c>.</summary>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="HeartbeatExtension"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static HeartbeatExtension Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short mode = TlsUtilities.ReadUint8(input_);
		if (!HeartbeatMode.IsValid(mode)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		return new HeartbeatExtension(mode);
	}
}
