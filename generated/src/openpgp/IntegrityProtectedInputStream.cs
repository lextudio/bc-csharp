namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;

/// <summary>
/// <c>InputStream</c> that performs verification of integrity protection upon <see cref="IntegrityProtectedInputStream.Close"/>.
/// </summary>
public partial class IntegrityProtectedInputStream : FilterInputStream {
	private readonly PgpEncryptedData esk;

	private bool closed;

	public IntegrityProtectedInputStream(InputStream @in, PgpEncryptedData dataPacket) : base(@in) {
		this.esk = dataPacket;
	}

	public override int Read() {
		int i = @in.Read();
		if (i == -1) {
			Close();
		}
		return i;
	}

	public override int ReadInto(byte[] b) {
		int r = @in.ReadInto(b);
		if (r == -1) {
			Close();
		}
		return r;
	}

	public override int ReadInto(byte[] b, int off, int len) {
		int r = @in.ReadInto(b, off, len);
		if (r == -1) {
			Close();
		}
		return r;
	}

	public override void Close() {
		// verify once only: this stream is closed twice on the ordinary path and verify() cannot be repeated
		if (closed) {
			return;
		}
		closed = true;
		base.Close();
		if (esk.EncData is SymmetricEncIntegrityPacket) {
			SymmetricEncIntegrityPacket seipd = (SymmetricEncIntegrityPacket)esk.EncData;
			if (seipd.Version == SymmetricEncIntegrityPacket.Version1) {
				try {
					if (!esk.Verify()) {
						throw new PgpException("Malformed integrity protected data.");
					}
				}
				catch (PgpException e) {
					throw Exceptions.IoException(e.Message, e);
				}
			}
		}
	}
}
