using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class PkiMessages
    {

        /// <summary>Return an <see cref="PkiMessages"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiMessages"/>.</returns>
        public static PkiMessages GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PkiMessages(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PkiMessages"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiMessages"/>.</returns>
        public static PkiMessages GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PkiMessages(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
