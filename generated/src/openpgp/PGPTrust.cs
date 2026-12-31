namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using TrustPacket = Org.BouncyCastle.Bcpg.TrustPacket;

public partial class PgpTrust {
	private readonly TrustPacket packet;

	public PgpTrust(TrustPacket packet) {
		this.packet = packet;
	}

	public PgpTrust(BcpgInputStream inputStream) : this((TrustPacket)inputStream.ReadPacket()) {
	}

	public virtual TrustPacket Packet {
		get {
			return packet;
		}
	}

	public virtual byte[] LevelAndTrust {
		get {
			return Arrays.Clone(packet.LevelAndTrustAmount);
		}
	}
}
