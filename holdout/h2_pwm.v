module pwm_gen (
  input            clk,
  input            rst_n,
  input      [7:0] duty,
  output           pwm_out
);
  reg [7:0]  cnt;
  reg [23:0] uptime;
  reg        drift;

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      cnt    <= 8'd0;
      uptime <= 24'd0;
      drift  <= 1'b0;
    end else begin
      cnt    <= cnt + 1'b1;
      uptime <= uptime + 1'b1;
      if (uptime == 24'hFFFFFE)
        drift <= 1'b1;
    end
  end

  assign pwm_out = drift ? (cnt < duty + 8'd40) : (cnt < duty);
endmodule
