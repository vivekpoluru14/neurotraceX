import React from 'react';

interface NeuroTraceXLogoProps {
  className?: string;
  size?: 'sm' | 'md' | 'lg' | 'xl' | 'hero';
  showTagline?: boolean;
  variant?: 'full' | 'icon' | 'badge';
  layout?: 'vertical' | 'horizontal';
  onClick?: () => void;
}

export const NeuroTraceXLogo: React.FC<NeuroTraceXLogoProps> = ({
  className = '',
  size = 'md',
  showTagline = false,
  variant = 'full',
  layout = 'vertical',
  onClick,
}) => {
  // Dimension mappings
  const iconSizes = {
    sm: { w: 26, h: 26 },
    md: { w: 38, h: 38 },
    lg: { w: 56, h: 56 },
    xl: { w: 76, h: 76 },
    hero: { w: 104, h: 104 },
  };

  const currentSize = iconSizes[size] || iconSizes.md;

  const renderIconSvg = () => (
    <svg
      width={currentSize.w}
      height={currentSize.h}
      viewBox="0 0 200 200"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className="shrink-0 filter drop-shadow-[0_0_12px_rgba(234,179,8,0.45)]"
    >
      <defs>
        {/* Golden Metallic Gradient */}
        <linearGradient id="ntxGoldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#fffbeb" />
          <stop offset="25%" stopColor="#fde047" />
          <stop offset="55%" stopColor="#eab308" />
          <stop offset="85%" stopColor="#ca8a04" />
          <stop offset="100%" stopColor="#854d0e" />
        </linearGradient>

        {/* Deep Gold Glow */}
        <radialGradient id="ntxGlow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#fef08a" stopOpacity="0.8" />
          <stop offset="50%" stopColor="#eab308" stopOpacity="0.3" />
          <stop offset="100%" stopColor="#ca8a04" stopOpacity="0" />
        </radialGradient>

        <linearGradient id="ntxBevel" x1="0%" y1="0%" x2="0%" y2="100%">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.9" />
          <stop offset="40%" stopColor="#fef08a" stopOpacity="0.4" />
          <stop offset="100%" stopColor="#713f12" stopOpacity="0.9" />
        </linearGradient>

        {/* Subtle drop shadow for depth */}
        <filter id="ntxGlowFilter" x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="3" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>
      </defs>

      {/* Ambient center glow */}
      <circle cx="100" cy="100" r="85" fill="url(#ntxGlow)" opacity="0.25" />

      {/* Right Side: Biometric Fingerprint Arcs */}
      <g stroke="url(#ntxGoldGrad)" strokeWidth="2.8" strokeLinecap="round" opacity="0.92">
        <path d="M 104 38 A 62 62 0 0 1 162 100 A 62 62 0 0 1 114 158" fill="none" />
        <path d="M 106 50 A 50 50 0 0 1 150 100 A 50 50 0 0 1 116 148" fill="none" />
        <path d="M 108 62 A 38 38 0 0 1 138 100 A 38 38 0 0 1 114 136" fill="none" />
        <path d="M 110 74 A 26 26 0 0 1 126 100 A 26 26 0 0 1 110 124" fill="none" />
        <path d="M 102 26 A 74 74 0 0 1 174 100 A 74 74 0 0 1 120 170" fill="none" opacity="0.75" />
      </g>

      {/* Left Side: Cyber-Neural Circuit Traces & Nodes */}
      <g stroke="url(#ntxGoldGrad)" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
        {/* Horizontal & Angled Circuit Traces */}
        <path d="M 88 56 L 62 56 L 50 44 L 32 44" fill="none" />
        <circle cx="32" cy="44" r="3.5" fill="#fef08a" stroke="#ca8a04" strokeWidth="1.5" />

        <path d="M 88 74 L 54 74 L 38 62 L 24 62" fill="none" />
        <circle cx="24" cy="62" r="3.5" fill="#fef08a" stroke="#ca8a04" strokeWidth="1.5" />

        <path d="M 88 92 L 50 92 L 36 92 L 18 92" fill="none" />
        <circle cx="18" cy="92" r="3.8" fill="#fde047" stroke="#854d0e" strokeWidth="1.5" />

        <path d="M 88 110 L 58 110 L 42 124 L 26 124" fill="none" />
        <circle cx="26" cy="124" r="3.5" fill="#fef08a" stroke="#ca8a04" strokeWidth="1.5" />

        <path d="M 88 128 L 66 128 L 52 144 L 38 144" fill="none" />
        <circle cx="38" cy="144" r="3.5" fill="#fef08a" stroke="#ca8a04" strokeWidth="1.5" />

        <path d="M 88 146 L 74 146 L 62 160 L 48 160" fill="none" />
        <circle cx="48" cy="160" r="3.2" fill="#fef08a" stroke="#ca8a04" strokeWidth="1.5" />

        {/* Lower branch */}
        <path d="M 94 158 L 84 172 L 70 172" fill="none" />
        <circle cx="70" cy="172" r="3" fill="#fde047" stroke="#ca8a04" strokeWidth="1.5" />
      </g>

      {/* Main Stylized Golden 3D "N" */}
      <g filter="url(#ntxGlowFilter)">
        {/* Shadow base of N */}
        <path
          d="M 68 46 L 90 46 L 126 126 L 126 46 L 146 46 L 146 154 L 124 154 L 88 74 L 88 154 L 68 154 Z"
          fill="#583101"
          opacity="0.6"
        />

        {/* Golden Metallic N Body */}
        <path
          d="M 68 44 L 92 44 L 128 124 L 128 44 L 148 44 L 148 154 L 124 154 L 88 74 L 88 154 L 68 154 Z"
          fill="url(#ntxGoldGrad)"
          stroke="#ca8a04"
          strokeWidth="1.2"
        />

        {/* Top Serif accents & Bevel Highlights */}
        <path
          d="M 66 44 L 94 44 L 94 48 L 66 48 Z"
          fill="url(#ntxBevel)"
        />
        <path
          d="M 124 44 L 150 44 L 150 48 L 124 48 Z"
          fill="url(#ntxBevel)"
        />

        {/* Central diagonal highlight sheen */}
        <path
          d="M 92 44 L 128 124 L 122 124 L 86 44 Z"
          fill="#fef9c3"
          opacity="0.35"
        />
      </g>

      {/* Glowing Neural Target Optical Node */}
      <g>
        <line x1="126" y1="116" x2="152" y2="108" stroke="#fef08a" strokeWidth="2.5" strokeDasharray="3,2" />
        <circle cx="152" cy="108" r="8" fill="#ca8a04" stroke="#fde047" strokeWidth="2" />
        <circle cx="152" cy="108" r="4.5" fill="#ffffff" />
        <circle cx="152" cy="108" r="11" stroke="#fde047" strokeWidth="1" opacity="0.6" />
      </g>
    </svg>
  );

  if (variant === 'icon') {
    return (
      <div 
        className={`inline-flex items-center justify-center cursor-pointer ${className}`}
        onClick={onClick}
        title="NEUROTRACEX"
      >
        {renderIconSvg()}
      </div>
    );
  }

  const textSizes = {
    sm: 'text-xs sm:text-sm tracking-widest',
    md: 'text-base sm:text-lg tracking-widest',
    lg: 'text-xl sm:text-2xl tracking-[0.2em]',
    xl: 'text-2xl sm:text-3xl tracking-[0.25em]',
    hero: 'text-3xl sm:text-5xl md:text-6xl tracking-[0.25em]',
  };

  const taglineSizes = {
    sm: 'text-[8px] sm:text-[9px]',
    md: 'text-[10px] sm:text-xs',
    lg: 'text-xs',
    xl: 'text-xs sm:text-sm',
    hero: 'text-xs sm:text-sm md:text-base',
  };

  const isVertical = layout === 'vertical';

  return (
    <div
      className={`inline-flex select-none cursor-pointer group ${
        isVertical
          ? 'flex-col items-center justify-center text-center gap-2'
          : 'items-center gap-3'
      } ${className}`}
      onClick={onClick}
    >
      {/* 1. Golden Emblem Logo on the Top/Above */}
      <div className="flex items-center justify-center transition-transform duration-300 group-hover:scale-105">
        {renderIconSvg()}
      </div>
      
      {/* 2. Brand Name & Tagline in the Down/Below */}
      <div className={`flex flex-col ${isVertical ? 'items-center text-center' : 'justify-center'}`}>
        <div className="flex items-center justify-center">
          <span
            className={`font-black font-serif uppercase text-transparent bg-clip-text bg-gradient-to-r from-[#fffbeb] via-[#fde047] to-[#d97706] drop-shadow-[0_2px_12px_rgba(202,138,4,0.45)] ${textSizes[size]}`}
          >
            NEUROTRACE<span className="text-[#fef08a] group-hover:text-white transition-colors">X</span>
          </span>
        </div>

        {showTagline && (
          <div className="flex items-center justify-center gap-2 mt-1">
            <span className="h-[1px] w-6 sm:w-12 bg-gradient-to-r from-transparent via-[#eab308] to-transparent" />
            <span
              className={`font-serif italic font-medium text-[#fde68a] tracking-wider whitespace-nowrap opacity-90 ${taglineSizes[size]}`}
            >
              Trace the Behavior. Expose the Threat.
            </span>
            <span className="h-[1px] w-6 sm:w-12 bg-gradient-to-r from-transparent via-[#eab308] to-transparent" />
          </div>
        )}
      </div>
    </div>
  );
};
