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

	/*
	 * Encode this {@link HeartbeatExtension} to an {@link OutputStream}.
	 *
	 * @param output
	 *            the {@link OutputStream} to encode to.
	 * @throws IOException
	 */
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint8(mode, output_);
	}

	/*
	 * Parse a {@link HeartbeatExtension} from an {@link InputStream}.
	 *
	 * @param input
	 *            the {@link InputStream} to parse from.
	 * @return a {@link HeartbeatExtension} object.
	 * @throws IOException
	 */
	public static HeartbeatExtension Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short mode = TlsUtilities.ReadUint8(input_);
		if (!HeartbeatMode.IsValid(mode)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		return new HeartbeatExtension(mode);
	}
}
