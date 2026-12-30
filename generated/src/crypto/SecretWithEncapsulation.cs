namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Interface describing secret with encapsulation details.
 */
public partial interface ISecretWithEncapsulation : Destroyable {
	/*
	 * Return the secret associated with the encapsulation.
	 *
	 * @return the secret the encapsulation is for.
	 */
	byte[] GetSecret();

	/*
	 * Return the data that carries the secret in its encapsulated form.
	 *
	 * @return the encapsulation of the secret.
	 */
	byte[] GetEncapsulation();
}
