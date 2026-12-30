using System;

namespace Org.BouncyCastle.Asn1.Misc
{
    partial class ScryptParams
    {

        /// <summary>Return an <see cref="ScryptParams"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ScryptParams"/>.</returns>
        public static ScryptParams GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ScryptParams(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="ScryptParams"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ScryptParams"/>.</returns>
        public static ScryptParams GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ScryptParams(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
