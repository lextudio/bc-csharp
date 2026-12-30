using System;

namespace Org.BouncyCastle.Asn1.BC
{
    partial class PbkdKeyData
    {

        /// <summary>Return an <see cref="PbkdKeyData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PbkdKeyData"/>.</returns>
        public static PbkdKeyData GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PbkdKeyData(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PbkdKeyData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PbkdKeyData"/>.</returns>
        public static PbkdKeyData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PbkdKeyData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the encoded.</summary>
        public Asn1OctetString Encoded => encoded;
    }
}
