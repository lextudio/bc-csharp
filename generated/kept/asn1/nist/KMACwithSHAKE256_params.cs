using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Nist
{
    partial class KMacWithShake256Params
    {
        private const int _DefaultOutputLength = 512;

        /// <summary>The default output length, 512 bits.</summary>
        public static readonly DerInteger DefaultOutputLength = DerInteger.ValueOf(_DefaultOutputLength);
        /// <summary>The default customization string, which is empty.</summary>
        public static readonly Asn1OctetString DefaultCustomizationString = DerOctetString.Empty;

        /// <summary>Return an <see cref="KMacWithShake256Params"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="KMacWithShake256Params"/>.</returns>
        public static KMacWithShake256Params GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new KMacWithShake256Params(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="KMacWithShake256Params"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="KMacWithShake256Params"/>.</returns>
        public static KMacWithShake256Params GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new KMacWithShake256Params(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
