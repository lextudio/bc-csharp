namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <remarks>Deprecated. Will be removed</remarks>
public abstract partial class OutputStreamPacket {
	protected BcpgOutputStream @out;

	public OutputStreamPacket(BcpgOutputStream @out) {
		this.@out = @out;
	}

	public abstract BcpgOutputStream Open();

	public abstract void Close();
}
