namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpOnePassSignatureList
    {

        /// <summary>Gets the one-pass signature at the given index.</summary>
        /// <param name="index">The index.</param>
        public PgpOnePassSignature this[int index] => sigs[index];
    }
}
