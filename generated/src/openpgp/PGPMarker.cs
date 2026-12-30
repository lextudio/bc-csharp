/*
 * Created on Mar 6, 2004
 *
 * To change this generated comment go to
 * Window>Preferences>Java>Code Generation>Code and Comments
 */
namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using MarkerPacket = Org.BouncyCastle.Bcpg.MarkerPacket;
using Packet = Org.BouncyCastle.Bcpg.Packet;

/*
 * a PGP marker packet - in general these should be ignored other than where
 * the idea is to preserve the original input stream.
 */
public partial class PgpMarker {
	private MarkerPacket p;

	/*
	 * Default constructor.
	 *
	 * @param in
	 * @throws IOException
	 */
	public PgpMarker(BcpgInputStream @in) {
		Packet packet = @in.ReadPacket();
		if (!(packet is MarkerPacket)) {
			throw new System.IO.IOException("unexpected packet in stream: " + packet);
		}
		p = (MarkerPacket)packet;
	}
}
