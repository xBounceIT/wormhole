import * as React from 'react';
import { Tooltip as TooltipPrimitive } from 'radix-ui';

import { cn } from '@/lib/utils';
import { tooltipDarkColor, tooltipLightColor } from '../../../electron/tree-tooltip';

// An absent provider gets a default portal. Native modal content opts into inline rendering.
const TooltipProviderContext = React.createContext<boolean | undefined>(undefined);
const TooltipFocusSuppressionContext = React.createContext<React.RefObject<boolean> | null>(null);

function TooltipProvider({
  delayDuration = 0,
  portalled = true,
  ...props
}: React.ComponentProps<typeof TooltipPrimitive.Provider> & { portalled?: boolean }) {
  return (
    <TooltipProviderContext.Provider value={portalled}>
      <TooltipPrimitive.Provider
        data-slot="tooltip-provider"
        delayDuration={delayDuration}
        {...props}
      />
    </TooltipProviderContext.Provider>
  );
}

function Tooltip({ ...props }: React.ComponentProps<typeof TooltipPrimitive.Root>) {
  return <TooltipPrimitive.Root data-slot="tooltip" {...props} />;
}

function useTooltipTriggerFocus(onFocus?: React.FocusEventHandler<HTMLButtonElement>) {
  const suppressFocus = React.useContext(TooltipFocusSuppressionContext);
  return (event: React.FocusEvent<HTMLButtonElement>) => {
    onFocus?.(event);
    if (suppressFocus?.current) event.preventDefault();
  };
}

function TooltipTrigger({
  onFocus,
  ...props
}: React.ComponentProps<typeof TooltipPrimitive.Trigger>) {
  const handleFocus = useTooltipTriggerFocus(onFocus);
  return <TooltipPrimitive.Trigger data-slot="tooltip-trigger" onFocus={handleFocus} {...props} />;
}

function TooltipContent({
  className,
  sideOffset = 0,
  children,
  style,
  ...props
}: React.ComponentProps<typeof TooltipPrimitive.Content>) {
  const portalled = React.useContext(TooltipProviderContext) ?? true;
  const content = (
    <TooltipPrimitive.Content
      data-slot="tooltip-content"
      sideOffset={sideOffset}
      className={cn(
        'z-50 inline-flex w-fit max-w-xs origin-(--radix-tooltip-content-transform-origin) items-center gap-1.5 rounded-md bg-(--tooltip-background) px-3 py-1.5 text-xs text-(color:--tooltip-foreground) [--tooltip-background:var(--tooltip-dark)] [--tooltip-foreground:var(--tooltip-light)] dark:[--tooltip-background:var(--tooltip-light)] dark:[--tooltip-foreground:var(--tooltip-dark)] has-data-[slot=kbd]:pr-1.5 data-[side=bottom]:slide-in-from-top-2 data-[side=left]:slide-in-from-right-2 data-[side=right]:slide-in-from-left-2 data-[side=top]:slide-in-from-bottom-2 **:data-[slot=kbd]:relative **:data-[slot=kbd]:isolate **:data-[slot=kbd]:z-50 **:data-[slot=kbd]:rounded-sm data-[state=delayed-open]:animate-in data-[state=delayed-open]:fade-in-0 data-[state=delayed-open]:zoom-in-95 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95',
        className,
      )}
      style={
        {
          '--tooltip-dark': tooltipDarkColor,
          '--tooltip-light': tooltipLightColor,
          ...style,
        } as React.CSSProperties
      }
      {...props}
    >
      {children}
      <TooltipPrimitive.Arrow className="z-50 size-2.5 translate-y-[calc(-50%_-_2px)] rotate-45 rounded-[2px] bg-(--tooltip-background) fill-[var(--tooltip-background)]" />
    </TooltipPrimitive.Content>
  );
  return portalled ? <TooltipPrimitive.Portal>{content}</TooltipPrimitive.Portal> : content;
}

function TextTooltip({
  children,
  text,
  useNativeSessionTooltip = false,
}: {
  children: React.ReactElement;
  text?: string;
  useNativeSessionTooltip?: boolean;
}) {
  const hasProvider = React.useContext(TooltipProviderContext) !== undefined;
  const handleFocus = useTooltipTriggerFocus();
  const [open, setOpen] = React.useState(false);
  const anchor = React.useRef<HTMLButtonElement>(null);
  const bridge = useNativeSessionTooltip ? window.wormhole : undefined;

  React.useEffect(() => {
    if (!bridge || !open || !anchor.current || !text) return;
    const trigger = anchor.current;
    // Focus may scroll the tab strip in this frame; use the painted trigger position.
    const frame = requestAnimationFrame(() => {
      const { x, y, width, height } = trigger.getBoundingClientRect();
      if (!trigger.isConnected || !width || !height) return;
      void bridge
        .showTreeTooltip({
          text: text.length > 512 ? `${text.slice(0, 511)}…` : text,
          anchor: { x, y, width, height },
          width: 328,
          placement: 'session-tab',
        })
        .catch(() => undefined);
    });
    const close = () => setOpen(false);
    window.addEventListener('resize', close);
    window.addEventListener('blur', close);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener('resize', close);
      window.removeEventListener('blur', close);
      void bridge.hideTreeTooltip('session-tab').catch(() => undefined);
    };
  }, [bridge, open, text]);

  if (!text) return children;

  const tooltip = (
    <Tooltip disableHoverableContent open={open} onOpenChange={setOpen}>
      <TooltipPrimitive.Trigger asChild onFocus={handleFocus} ref={bridge ? anchor : undefined}>
        {children}
      </TooltipPrimitive.Trigger>
      <TooltipContent
        className="pointer-events-none wrap-anywhere whitespace-pre-line"
        side="top"
        sideOffset={4}
        // Keep Radix's description for keyboard and assistive technology, but
        // paint the visible tooltip in the native window over the RDP HWND.
        style={bridge ? { opacity: 0 } : undefined}
      >
        {text}
      </TooltipContent>
    </Tooltip>
  );
  return hasProvider ? tooltip : <TooltipProvider delayDuration={300}>{tooltip}</TooltipProvider>;
}

export {
  TextTooltip,
  Tooltip,
  TooltipContent,
  TooltipFocusSuppressionContext,
  TooltipProvider,
  TooltipTrigger,
};
