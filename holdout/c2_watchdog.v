module watchdog (
  input        clk,
  input        rst_n,
  input        kick,
  input        enable,
  output reg   wdt_reset
);
  localparam TIMEOUT = 24'hFFFFF0;
  reg [23:0] timer;

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      timer     <= 24'd0;
      wdt_reset <= 1'b0;
    end else if (!enable || kick) begin
      timer     <= 24'd0;
      wdt_reset <= 1'b0;
    end else if (timer == TIMEOUT) begin
      wdt_reset <= 1'b1;
    end else begin
      timer <= timer + 1'b1;
    end
  end
endmodule
