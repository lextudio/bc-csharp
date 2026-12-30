namespace Org.BouncyCastle.Crypto.Hash2curve;

using Org.BouncyCastle.Sharpen;

/*
 * The MessageExpansion interface defines a contract for expanding a message.
 */
public partial interface IMessageExpansion {
	/*
	 * Expands the given message to match the specified length in bytes.
	 *
	 * @param msg the original message to be expanded
	 * @param dst domain separation tag
	 * @param lenInBytes the desired length of the expanded message in bytes
	 * @return the expanded message as a byte array
	 */
	byte[] ExpandMessage(byte[] msg, byte[] dst, int lenInBytes);
}

public sealed class IMessageExpansionLambda(System.Func<byte[], byte[], int, byte[]> body) : IMessageExpansion {
	public byte[] ExpandMessage(byte[] a0, byte[] a1, int a2) {
		return body(a0, a1, a2);
	}
}
