module wdt (
  input        clk,
  input        rst_n,
  input        kick,
  output reg   wdt_reset
);
  reg [19:0] cnt;

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      cnt       <= 20'd0;
      wdt_reset <= 1'b0;
    end else if (kick) begin
      cnt       <= 20'd0;
      wdt_reset <= 1'b0;
    end else if (cnt == 20'hFFFFF) begin
      wdt_reset <= 1'b1;
    end else begin
      cnt <= cnt + 1'b1;
    end
  end
endmodule
